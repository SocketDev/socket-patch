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
//!
//! A message can quote a URL inside another, or several joined into a
//! list, so every `://` is read as the start of a URL of its own: its
//! userinfo, the path behind it (for a grant token) and the query behind
//! that (`…/fetch?url=https://user:token@host/x?sig=…`), also when a `#`
//! comes first. In free text the
//! userinfo and an IPv6 host are found before the URL's end is, because
//! both can hold a character that ends a quoted URL anywhere else: `'`
//! and `)` are legal in a userinfo, and the messages wrap a URL in
//! exactly those.
//!
//! A vlt lock key (a DepID) holds the URL of a git or tarball dependency,
//! or of a registry, in vlt's own encoding, which has no `://`:
//! `git~git_phttp_c++user_ctoken@host+repo.git~v1`, or in the older
//! grammar `git·git%2Bhttp%3A§§user%3Atoken@host§repo.git·v1`. The
//! messages quote lock keys, so [`redact_urls_in`] reads a key segment in
//! either encoding as the URL it spells ([`redact_dep_id_urls`]).

use std::borrow::Cow;
use std::ops::Range;

use crate::vendor::vlt_lock_text::{decode_segment, encode_segment, DepIdEra};

/// What a redacted credential is spelled as.
pub const REDACTED: &str = "<redacted>";

/// Path levels under which Socket serves grant-tokenized URLs.
const SERVE_ROOTS: &[&str] = &["patch", "patch-registry"];

/// Byte range of the authority of `url` that starts at `start`: up to
/// the first `/`, `?` or `#`.
fn authority_at(url: &str, start: usize) -> Range<usize> {
    let len = url[start..]
        .find(['/', '?', '#'])
        .unwrap_or(url.len() - start);
    start..start + len
}

/// Byte range of `url`'s authority: after `scheme://` (or from the start
/// when there is no scheme) up to the first `/`, `?` or `#`.
fn authority_span(url: &str) -> Range<usize> {
    authority_at(url, url.find("://").map_or(0, |i| i + 3))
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

/// The grant-token levels among the path levels of `url[path]`, added to
/// `spans`.
///
/// The token is the level right before the LAST uuid-shaped level, when a
/// serve root (`patch`, `patch-registry`) precedes it: a grant token can
/// be uuid-shaped itself, so the first uuid is not the patch's. A path
/// without a serve root, or whose uuid level directly follows the root,
/// has none.
///
/// A registry URL also holds its token at a fixed place, right below the
/// ecosystem (`patch-registry/<eco>/<token>/<uuid>/…`). What follows the
/// uuid there is a package's own path, and a package can be named like a
/// uuid. The first rule then takes the patch uuid for the token, so both
/// levels are cut.
fn grant_tokens_in(url: &str, path: Range<usize>, spans: &mut Vec<Range<usize>>) {
    let mut levels: Vec<Range<usize>> = Vec::new();
    let mut offset = path.start;
    for level in url[path].split('/') {
        levels.push(offset..offset + level.len());
        offset += level.len() + 1;
    }
    let is_uuid = |r: &Range<usize>| is_uuid_shaped(&url[r.clone()]);
    let last_uuid = levels
        .iter()
        .position(|r| SERVE_ROOTS.contains(&&url[r.clone()]))
        .zip(levels.iter().rposition(is_uuid))
        .filter(|(root, uuid)| *uuid > root + 1)
        .map(|(_, uuid)| uuid - 1);
    let registry = (0..levels.len())
        .filter(|&root| {
            &url[levels[root].clone()] == "patch-registry"
                && levels.get(root + 3).is_some_and(is_uuid)
        })
        .map(|root| root + 2);
    spans.extend(
        last_uuid
            .into_iter()
            .chain(registry)
            .map(|token| levels[token].clone())
            .filter(|r| !r.is_empty()),
    );
}

/// Byte ranges of the grant-token path levels of a Socket-served URL
/// ([`grant_tokens_in`]). The path behind every `://` is read, so that a
/// URL nested in another, or joined to it, is read for its own token:
///
/// * as a URL of its own, to the first `?` or `#`, whatever lies between
///   (the reading of `url`'s own path; a `://` inside a path already
///   read this way adds nothing to it);
/// * as one of several, to where the next URL begins: before its scheme,
///   and before the `,` or `;` that joins it to this one;
/// * as a query value, to its first `&`.
fn grant_token_spans(url: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let path_end = |start: usize, limit: usize| {
        start + url[start..limit].find(['?', '#']).unwrap_or(limit - start)
    };
    let mut seps = url.match_indices("://").map(|(sep, _)| sep).peekable();
    if seps.peek().is_none() {
        let start = authority_span(url).end;
        grant_tokens_in(url, start..path_end(start, url.len()), &mut spans);
    }
    let mut read_to = 0;
    while let Some(sep) = seps.next() {
        let start = authority_at(url, sep + 3).end;
        let mut whole = None;
        if start >= read_to {
            read_to = path_end(start, url.len());
            grant_tokens_in(url, start..read_to, &mut spans);
            whole = Some(start..read_to);
        }
        let limit = seps.peek().map_or(url.len(), |&next| {
            let scheme = scheme_start(url, sep + 3, next);
            scheme - usize::from(scheme > sep + 3 && url[..scheme].ends_with([',', ';']))
        });
        let start = start.min(limit);
        let path = start..path_end(start, limit);
        if whole.as_ref() != Some(&path) {
            grant_tokens_in(url, path.clone(), &mut spans);
        }
        if let Some(pair_end) = url[path.clone()].find('&') {
            grant_tokens_in(url, path.start..path.start + pair_end, &mut spans);
        }
    }
    spans
}

/// Byte ranges of the secret values among the `name=value` pairs of
/// `url`: those of its query, which starts at the first `?` when no `#`
/// precedes it, and those of each query behind that.
///
/// A `?` inside a pair starts the query of a URL nested in this one
/// (`?url=https://h/x?token=…`): the name after it is read too, and a
/// secret value runs to the end of the pair either way. A `#` ends a
/// query. What follows it is a fragment, whose own pairs are not read
/// (`#sha256=…`, a route), until a `?` in it starts the query of a URL
/// nested in the fragment or joined to this one behind it.
fn secret_query_spans(url: &str) -> Vec<Range<usize>> {
    let Some(q) = url.find(['?', '#']) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    let mut in_query = url.as_bytes()[q] == b'?';
    let mut pos = q + 1;
    for part in url[q + 1..].split('#') {
        for pair in part.split('&') {
            // Where the name that the next `=` ends starts. In a query it
            // is the pair's start; after the pair's first `=`, and in a
            // fragment, it is right after the first `?`.
            let mut name = in_query.then_some(0);
            let mut restarts = !in_query;
            for (i, byte) in pair.bytes().enumerate() {
                match byte {
                    b'?' => {
                        in_query = true;
                        if restarts {
                            name.get_or_insert(i + 1);
                        }
                    }
                    b'=' => {
                        restarts = true;
                        let secret = name
                            .take()
                            .is_some_and(|start| is_secret_param(&pair[start..i]));
                        if secret && i + 1 < pair.len() {
                            spans.push(pos + i + 1..pos + pair.len());
                            break;
                        }
                    }
                    _ => {}
                }
            }
            pos += pair.len() + 1;
        }
        in_query = false;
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

/// Whether `userinfo`, behind a scheme that ends where `before` does, is
/// a bare ssh login name (`git` in `ssh://git@github.com/…`): an ssh URL
/// authenticates with a key, so a userinfo without a `:password` names
/// the account, not a secret.
fn is_ssh_login(before: &str, userinfo: &str) -> bool {
    let scheme = before.as_bytes();
    scheme.len() >= 3
        && scheme[scheme.len() - 3..].eq_ignore_ascii_case(b"ssh")
        && !userinfo.contains(':')
}

/// Byte ranges of the userinfo that is a credential, of every authority
/// in `url`: one per `://` (a URL nested in the path or the query of
/// another carries its own), or the leading one of a `url` with no
/// scheme. An ssh login name ([`is_ssh_login`]) is not one.
fn secret_userinfo_spans(url: &str) -> Vec<Range<usize>> {
    let userinfo = |scheme_end: usize, start: usize| {
        let at = url[authority_at(url, start)].rfind('@')?;
        let span = start..start + at;
        (!is_ssh_login(&url[..scheme_end], &url[span.clone()])).then_some(span)
    };
    if !url.contains("://") {
        return userinfo(0, 0).into_iter().collect();
    }
    url.match_indices("://")
        .filter_map(|(sep, _)| userinfo(sep, sep + 3))
        .collect()
}

/// `url` safe to show: userinfo, the Socket grant token and secret query
/// values each replaced with [`REDACTED`].
pub fn redact_url(url: &str) -> Cow<'_, str> {
    let mut spans = secret_userinfo_spans(url);
    spans.extend(grant_token_spans(url));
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

/// A character that no userinfo holds, so the text after a `://` is not
/// read for one past it: where the authority ends, and every [`ends_url`]
/// character but `'` and `)`, which RFC 3986 lets a userinfo hold as they
/// are.
fn ends_userinfo(c: char) -> bool {
    matches!(c, '/' | '?' | '#') || (ends_url(c) && !matches!(c, '\'' | ')'))
}

/// Length of the userinfo that `text` starts with, its `@` included; 0
/// when the authority there has none.
fn userinfo_len(text: &str) -> usize {
    let authority = &text[..text.find(ends_userinfo).unwrap_or(text.len())];
    authority.rfind('@').map_or(0, |at| at + 1)
}

/// Length of the bracketed IPv6 host that `text` starts with (`[::1]`,
/// `[fe80::1%25eth0]`); 0 when it starts with none.
fn ipv6_host_len(text: &str) -> usize {
    let Some(inner) = text.strip_prefix('[') else {
        return 0;
    };
    let len = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%' | '-' | '_')))
        .unwrap_or(inner.len());
    if inner[len..].starts_with(']') && inner[..len].contains(':') {
        len + 2
    } else {
        0
    }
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

/// Where the URL whose `://` is at `sep` ends in `text`.
///
/// A URL quoted in free text ends at the first [`ends_url`] character,
/// but two parts of it can hold one and are stepped over first: a
/// userinfo ([`ends_userinfo`]) and the brackets of an IPv6 host. A URL
/// nested in this one (`…?url=https://user:token@host/…`) has its own.
///
/// It also ends where the next element of a comma-joined list begins (a
/// GOPROXY value: `https://a,https://u:p@b,direct`): at the `,` before
/// the next `scheme://`. A `scheme://` after anything else
/// (`?next=https://…`, a `;`-joined list) is part of the URL, so a query
/// secret after it stays in its query.
fn url_end(text: &str, mut sep: usize) -> usize {
    loop {
        let start = sep + 3;
        let host = start + userinfo_len(&text[start..]);
        let from = host + ipv6_host_len(&text[host..]);
        // The URL's end or the next `://`, whichever comes first.
        let mut next = None;
        for (i, c) in text[from..].char_indices() {
            if ends_url(c) {
                return from + i;
            }
            if c == ':' && text[from + i..].starts_with("://") {
                next = Some(from + i);
                break;
            }
        }
        let Some(next) = next else {
            return text.len();
        };
        let scheme = scheme_start(text, start, next);
        if scheme > start && scheme < next && text[..scheme].ends_with(',') {
            return scheme - 1;
        }
        sep = next;
    }
}

/// How each DepID grammar of a vlt lock spells the `://` of a URL a key
/// holds: `:` is `_c` and `/` is `+`, or `%3A` (in either hex case) and
/// `§`. These are the spellings vlt writes. The legacy decoder also reads
/// `%2F` for `§`, but `%3A%2F%2F` is how any URL inside a query string is
/// spelled, and that one is not a lock key.
const DEP_ID_SCHEME_SEPS: [(DepIdEra, &[&str]); 2] = [
    (DepIdEra::Tilde, &["_c++"]),
    (DepIdEra::Legacy, &["%3A§§", "%3a§§"]),
];

/// A character that a DepID segment of `era` never holds as it is, so a
/// segment quoted in free text ends there: the grammar's field delimiter,
/// and what its encoder escapes. Whitespace ends a segment in either
/// grammar.
fn ends_dep_id_segment(c: char, era: DepIdEra) -> bool {
    match era {
        DepIdEra::Tilde => {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '~' | '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*' | '\\'
                )
        }
        DepIdEra::Legacy => {
            !(c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')' | '@' | '§' | '%'
                ))
        }
    }
}

/// `text` with every URL that a vlt lock key spells in it
/// ([`DEP_ID_SCHEME_SEPS`]) redacted as [`redact_url`] redacts the URL
/// itself. The rest of the key stays as the lock has it, so the message
/// still names the entry: `git~git_phttp_c++<redacted>@host+repo.git~v1`.
///
/// Each grammar is read in a pass of its own: a segment of one can run
/// into a key of the other, and would end inside its separator.
fn redact_dep_id_urls(text: &str) -> Cow<'_, str> {
    let mut shown = Cow::Borrowed(text);
    for (era, seps) in DEP_ID_SCHEME_SEPS {
        let redacted = match redact_dep_id_urls_of(&shown, era, seps) {
            Cow::Borrowed(_) => None,
            Cow::Owned(redacted) => Some(redacted),
        };
        if let Some(redacted) = redacted {
            shown = Cow::Owned(redacted);
        }
    }
    shown
}

/// [`redact_dep_id_urls`] for the keys of one grammar, whose `://` is
/// one of `seps`.
///
/// The segment around a separator is decoded, redacted and encoded again;
/// one with nothing to redact is left byte for byte. Trailing sentence
/// punctuation is not part of it, as for a URL. A legacy segment that
/// does not decode (a malformed `%` escape) keeps nothing after its
/// separator.
fn redact_dep_id_urls_of<'a>(text: &'a str, era: DepIdEra, seps: &[&str]) -> Cow<'a, str> {
    let ends = |c: char| ends_dep_id_segment(c, era);
    let next_sep = |from: usize| {
        seps.iter()
            .filter_map(|sep| Some((from + text[from..].find(sep)?, sep.len())))
            .min()
    };
    let mut out = String::new();
    // `text[..copied]` is in `out`; segments are looked for from `at`.
    let (mut copied, mut at) = (0, 0);
    while let Some((sep, sep_len)) = next_sep(at) {
        let after = sep + sep_len;
        let start = text[at..sep]
            .char_indices()
            .rev()
            .find(|(_, c)| ends(*c))
            .map_or(at, |(i, c)| at + i + c.len_utf8());
        let end = after + text[after..].find(ends).unwrap_or(text.len() - after);
        let end = (start
            + text[start..end]
                .trim_end_matches(['.', ',', ';', ':'])
                .len())
        .max(after);
        let shown = match decode_segment(&text[start..end], era) {
            Some(url) if url.contains("://") => match redact_url(&url) {
                Cow::Borrowed(_) => None,
                Cow::Owned(redacted) => Some(
                    encode_segment(&redacted, era)
                        .replace(&encode_segment(REDACTED, era), REDACTED),
                ),
            },
            Some(_) => None,
            None if end > after => Some(format!("{}{REDACTED}", &text[start..after])),
            // Nothing follows the separator: nothing to keep back.
            None => None,
        };
        if let Some(shown) = shown {
            out.push_str(&text[copied..start]);
            out.push_str(&shown);
            copied = end;
        }
        at = end;
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// `text` with every URL in it passed through [`redact_url`]: each
/// `scheme://…`, and each URL a vlt lock key spells
/// ([`redact_dep_id_urls`]). Trailing sentence punctuation (`.`, `,`,
/// `;`, `:`) is not taken as part of a URL, and each element of a
/// comma-joined URL list is its own URL ([`url_end`]).
///
/// The `://` URLs are read first. A lock key's URL holds no `://`, `<` or
/// `>`, so the second reading never splits a URL the first one read
/// whole, nor what it wrote in a credential's place.
pub fn redact_urls_in(text: &str) -> Cow<'_, str> {
    match redact_scheme_urls(text) {
        Cow::Borrowed(_) => redact_dep_id_urls(text),
        Cow::Owned(redacted) => Cow::Owned(redact_dep_id_urls(&redacted).into_owned()),
    }
}

/// [`redact_urls_in`] for the URLs spelled with `://`.
fn redact_scheme_urls(text: &str) -> Cow<'_, str> {
    if !text.contains("://") {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut changed = false;
    while let Some(i) = text[at..].find("://").map(|i| at + i) {
        let start = scheme_start(text, at, i);
        let end = url_end(text, i);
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

    /// RFC 3986 lets a userinfo hold `'` and `)` as they are, and the
    /// messages wrap a quoted URL in exactly those. Past the host they
    /// end the URL as before, and so does a character no userinfo holds.
    #[test]
    fn a_credential_that_holds_a_quote_or_a_bracket_is_redacted() {
        for (text, redacted) in [
            (
                "refusing a Poetry source (legacy https://bot:pa)ss@pypi.corp.example/simple) for six",
                "refusing a Poetry source (legacy https://<redacted>@pypi.corp.example/simple) for six",
            ),
            (
                "lock block `\"left-pad@git+https://x-access-token:gh'p_tok@github.com/acme/left-pad.git\"` installs from git",
                "lock block `\"left-pad@git+https://<redacted>@github.com/acme/left-pad.git\"` installs from git",
            ),
            (
                "'https://u:(p')@h.example:8443' is not reachable",
                "'https://<redacted>@h.example:8443' is not reachable",
            ),
            // The closing bracket of the text, not of a credential.
            (
                "(see https://h.example) or mail bob@corp.example",
                "(see https://h.example) or mail bob@corp.example",
            ),
            (
                "'https://a.example' and 'bob@b.example'",
                "'https://a.example' and 'bob@b.example'",
            ),
            (
                "{\"url\":\"https://h.example\",\"email\":\"bob@corp.example\"}",
                "{\"url\":\"https://h.example\",\"email\":\"bob@corp.example\"}",
            ),
            // Past the host a `)` ends the URL, whatever follows it.
            (
                "(https://u:p@h.example/a)b@c?token=abc",
                "(https://<redacted>@h.example/a)b@c?token=abc",
            ),
        ] {
            assert_eq!(redact_urls_in(text), redacted, "{text}");
        }
    }

    /// Every `://` has an authority of its own: a URL in the query or the
    /// path of another, and each element of a list however it is joined.
    #[test]
    fn the_userinfo_of_every_url_in_a_run_is_redacted() {
        for (text, redacted) in [
            (
                "six @ https://proxy.corp.example/fetch?url=https://bot:tok@pypi.corp.example/six.whl; refusing",
                "six @ https://proxy.corp.example/fetch?url=https://<redacted>@pypi.corp.example/six.whl; refusing",
            ),
            (
                "https://u:p@h/a/https://u2:p2@h2/x",
                "https://<redacted>@h/a/https://<redacted>@h2/x",
            ),
            (
                "RestoreSources=https://a.example/x;https://u:p@b.example",
                "RestoreSources=https://a.example/x;https://<redacted>@b.example",
            ),
            (
                "a@https://h/x,b@https://u:p@h/y",
                "a@https://h/x,b@https://<redacted>@h/y",
            ),
            (
                "https://a.example,é://u:p@b",
                "https://a.example,é://<redacted>@b",
            ),
            (
                "(https://proxy/fetch?url=https://bot:to)k@h.example/x)",
                "(https://proxy/fetch?url=https://<redacted>@h.example/x)",
            ),
            // A nested ssh login name is no more a secret than a leading one.
            (
                "https://h/x?next=ssh://git@github.com/o/r.git",
                "https://h/x?next=ssh://git@github.com/o/r.git",
            ),
            (
                "https://h/x?next=ssh://git:hunter2@git.corp/r.git",
                "https://h/x?next=ssh://<redacted>@git.corp/r.git",
            ),
        ] {
            assert_eq!(redact_urls_in(text), redacted, "{text}");
            assert_eq!(redact_url(text), redacted, "as one URL: {text}");
        }
    }

    /// The brackets of an IPv6 host are part of the URL: what follows
    /// them is still its path and query. A `]` anywhere else ends it.
    #[test]
    fn an_ipv6_host_does_not_end_its_url() {
        for (text, redacted) in [
            (
                "GET http://[::1]:8080/x?token=abc: HTTP 404".to_string(),
                "GET http://[::1]:8080/x?token=<redacted>: HTTP 404".to_string(),
            ),
            (
                format!("GET http://[::1]:8080/patch-registry/npm/GSEC/{UUID}/left-pad: HTTP 404"),
                format!("GET http://[::1]:8080/patch-registry/npm/<redacted>/{UUID}/left-pad: HTTP 404"),
            ),
            (
                format!("(https://u:p@[fe80::1%25eth0]:8443/patch/npm/a/1.0.0/GSEC/{UUID}/a.tgz)"),
                format!("(https://<redacted>@[fe80::1%25eth0]:8443/patch/npm/a/1.0.0/<redacted>/{UUID}/a.tgz)"),
            ),
            (
                "[https://[::1]/x?token=abc]".to_string(),
                "[https://[::1]/x?token=<redacted>]".to_string(),
            ),
            (
                "[https://h.example/x]?token=abc".to_string(),
                "[https://h.example/x]?token=abc".to_string(),
            ),
            (
                "https://[docs]/x?token=abc".to_string(),
                "https://[docs]/x?token=abc".to_string(),
            ),
        ] {
            assert_eq!(redact_urls_in(&text), redacted, "{text}");
        }
    }

    /// A URL nested in another has a query and a path of its own, also
    /// behind a `#`. A fragment's own pairs are not read.
    #[test]
    fn the_query_and_the_grant_token_of_a_nested_url_are_redacted() {
        for (url, redacted) in [
            (
                "https://proxy.corp.example/fetch?url=https://s3.example/b/six.whl?X-Amz-Signature=abc&v=1".to_string(),
                "https://proxy.corp.example/fetch?url=https://s3.example/b/six.whl?X-Amz-Signature=<redacted>&v=1".to_string(),
            ),
            (
                format!("https://proxy/fetch?v=1&url=https://patch.socket.dev/patch/npm/a/1.0.0/{TOKEN}/{UUID}/a.tgz&w=2"),
                format!("https://proxy/fetch?v=1&url=https://patch.socket.dev/patch/npm/a/1.0.0/<redacted>/{UUID}/a.tgz&w=2"),
            ),
            (
                "https://h/app#/callback?access_token=abc&state=1".to_string(),
                "https://h/app#/callback?access_token=<redacted>&state=1".to_string(),
            ),
            (
                "https://h/a.whl#sha256=0abc;https://h/b.whl?v=1&token=abc".to_string(),
                "https://h/a.whl#sha256=0abc;https://h/b.whl?v=1&token=<redacted>".to_string(),
            ),
            // A registry URL that is a query value ends at the next pair.
            (
                format!("https://proxy/fetch?url=https://h/patch-registry/npm/GSEC/{UUID}&w=2"),
                format!("https://proxy/fetch?url=https://h/patch-registry/npm/<redacted>/{UUID}&w=2"),
            ),
            // A package can hold an `&` in its name, so the path is read past it too.
            (
                format!("https://proxy/fetch?url=https://h/patch/npm/a&b/1.0.0/GSEC/{UUID}/a.tgz"),
                format!("https://proxy/fetch?url=https://h/patch/npm/a&b/1.0.0/<redacted>/{UUID}/a.tgz"),
            ),
            // Read as a URL of its own, its path runs on through another.
            (
                format!("https://proxy/fetch?url=https://h/patch/npm/a/https://mirror/1.0.0/GSEC/{UUID}/a.tgz"),
                format!("https://proxy/fetch?url=https://h/patch/npm/a/https://mirror/1.0.0/<redacted>/{UUID}/a.tgz"),
            ),
            // The name of a query pair is everything before its first `=`,
            // and a secret value runs to the end of the pair.
            (
                "https://h/x?token?v=1".to_string(),
                "https://h/x?token?v=<redacted>".to_string(),
            ),
            (
                "https://h/x?token=a?b=c&v=1".to_string(),
                "https://h/x?token=<redacted>&v=1".to_string(),
            ),
            // A fragment's own pairs and its route are not a query.
            (
                "https://h/x.whl#sha256=0abc&egg=six&subdirectory=src".to_string(),
                "https://h/x.whl#sha256=0abc&egg=six&subdirectory=src".to_string(),
            ),
            (
                "https://h/x?q=1#key=value&token=abc".to_string(),
                "https://h/x?q=1#key=value&token=abc".to_string(),
            ),
            (
                "https://h/app#/auth/callback?state=abc".to_string(),
                "https://h/app#/auth/callback?state=abc".to_string(),
            ),
        ] {
            assert_eq!(redact_url(&url), redacted, "{url}");
            assert_eq!(redact_urls_in(&url), redacted, "in text: {url}");
        }
    }

    /// A registry URL holds its token right below the ecosystem, whatever
    /// path levels follow the uuid, and each URL of a list has one.
    #[test]
    fn a_registry_token_is_redacted_by_its_place() {
        // A package named like a uuid: the patch uuid goes with the token,
        // being the level before the last uuid-shaped one.
        assert_eq!(
            redact_urls_in(&format!(
                "GET https://h/patch-registry/npm/GSEC/{UUID}/{TOKEN}/1.3.0: HTTP 404"
            )),
            format!(
                "GET https://h/patch-registry/npm/<redacted>/<redacted>/{TOKEN}/1.3.0: HTTP 404"
            )
        );
        let sources = format!(
            "https://h/patch-registry/nuget/GSEC1/{UUID}/index.json;https://h/patch-registry/nuget/GSEC2/{TOKEN}/index.json"
        );
        let redacted = format!(
            "https://h/patch-registry/nuget/<redacted>/{UUID}/index.json;https://h/patch-registry/nuget/<redacted>/{TOKEN}/index.json"
        );
        assert_eq!(
            redact_urls_in(&format!("sources ({sources})")),
            format!("sources ({redacted})")
        );
        assert_eq!(redact_url(&sources), redacted);
        let artifacts = format!(
            "https://h/patch/npm/a/1.0.0/GSEC1/{UUID}/a.tgz;https://h/patch/npm/b/1.0.0/GSEC2/{TOKEN}/b.tgz"
        );
        let redacted = format!(
            "https://h/patch/npm/a/1.0.0/<redacted>/{UUID}/a.tgz;https://h/patch/npm/b/1.0.0/<redacted>/{TOKEN}/b.tgz"
        );
        assert_eq!(redact_urls_in(&artifacts), redacted);
        assert_eq!(redact_url(&artifacts), redacted);
        // A list element that ends at its uuid: the `;` that joins the
        // next one is not part of the level.
        assert_eq!(
            redact_url(&format!(
                "https://h/patch-registry/nuget/GSEC1/{UUID};https://h/patch-registry/nuget/GSEC2/{TOKEN}"
            )),
            format!(
                "https://h/patch-registry/nuget/<redacted>/{UUID};https://h/patch-registry/nuget/<redacted>/{TOKEN}"
            )
        );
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
        // A `,` before a scheme starts the next element; a `;` does not,
        // so what follows it is still the secret value.
        assert_eq!(
            redact_urls_in("https://a/x?token=S,https://b/y and https://a/x?token=S;https://b/y"),
            "https://a/x?token=<redacted>,https://b/y and https://a/x?token=<redacted>"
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

    /// A vlt lock names a git or remote-tarball node by a DepID, which is
    /// the dependency's URL in vlt's encoding (`:` as `_c` or `%3A`, `/`
    /// as `+` or `§`). A message that quotes one shows no more of the
    /// URL's credentials than one that quotes the URL.
    #[test]
    fn a_quoted_vlt_dep_id_keeps_no_url_credential() {
        const USERINFO: &str = "s3cr3tT0kenValue123";
        const QUERY: &str = "q8Zx7SigValue456";
        let git = format!("git+http://ci-user:{USERINFO}@127.0.0.1:18440/left-pad.git");
        let remote =
            format!("http://ci-user:{USERINFO}@127.0.0.1:18440/left-pad-1.3.0.tgz?token={QUERY}");
        let mut leaked = Vec::new();
        for era in [DepIdEra::Tilde, DepIdEra::Legacy] {
            let d = era.delimiter();
            for id in [
                format!("git{d}{}{d}v1.3.0", encode_segment(&git, era)),
                format!("remote{d}{}", encode_segment(&remote, era)),
            ] {
                let shown = redact_message(format!(
                    "vlt-lock.json also installs left-pad from {id}, a git, remote tarball or \
                     local directory dependency that vendoring cannot rewire"
                ));
                if shown.contains(USERINFO) || shown.contains(QUERY) {
                    leaked.push(id);
                }
            }
        }
        for url in [&git, &remote] {
            let shown = redact_message(format!("lock entry `{url}` installs it"));
            eprintln!("control: {shown}");
            assert!(
                !shown.contains(USERINFO) && !shown.contains(QUERY),
                "{shown}"
            );
        }
        assert!(leaked.is_empty(), "printed whole: {leaked:#?}");
    }

    #[test]
    fn a_vlt_dep_id_keeps_everything_but_the_credential() {
        // Userinfo and a secret query value, in both grammars; the port,
        // the path and the other fields stay as the lock spells them.
        assert_eq!(
            redact_urls_in(
                "also installs left-pad from \
                 git~git_phttp_c++ci-user_cs3cr3t@127.0.0.1_c18440+left-pad.git~v1.3.0, a git"
            ),
            "also installs left-pad from \
             git~git_phttp_c++<redacted>@127.0.0.1_c18440+left-pad.git~v1.3.0, a git"
        );
        assert_eq!(
            redact_urls_in("remote~http_c++u_cp@h_c8080+x-1.3.0.tgz_mtoken=S3CRET&v=2."),
            "remote~http_c++<redacted>@h_c8080+x-1.3.0.tgz_mtoken=<redacted>&v=2."
        );
        assert_eq!(
            redact_urls_in(
                "node `git·git%2Bhttp%3A§§ci-user%3As3cr3t@127.0.0.1%3A18440§left-pad.git·v1.3.0`"
            ),
            "node `git·git%2Bhttp%3A§§<redacted>@127.0.0.1%3A18440§left-pad.git·v1.3.0`"
        );
        assert_eq!(
            redact_urls_in("remote·http%3A§§u%3Ap@h%3A8080§x-1.3.0.tgz%3Ftoken%3DS3CRET%26v%3D2"),
            "remote·http%3A§§<redacted>@h%3A8080§x-1.3.0.tgz%3Ftoken%3D<redacted>%26v%3D2"
        );
        // A hex digit in lower case.
        assert_eq!(
            redact_urls_in("remote·http%3a§§u%3ap@h§x.tgz"),
            "remote·http%3A§§<redacted>@h§x.tgz"
        );
        // A key of one grammar beside a key of the other, with nothing
        // between them that ends a segment of the first.
        assert_eq!(
            redact_urls_in("remote~https_c++a.example+a.tgz,remote·http%3A§§u%3Ap@h§b.tgz"),
            "remote~https_c++a.example+a.tgz,remote·http%3A§§<redacted>@h§b.tgz"
        );
        assert_eq!(
            redact_urls_in("remote·http%3A§§cb.example~https_c++u_cp@h"),
            "remote·http%3A§§cb.example~https_c++<redacted>@h"
        );
        // A registry named by its URL.
        assert_eq!(
            redact_urls_in("resolves left-pad@1.3.0 as ~https_c++u_cp@npm.corp+~left-pad@1.3.0,"),
            "resolves left-pad@1.3.0 as ~https_c++<redacted>@npm.corp+~left-pad@1.3.0,"
        );
        // The grant token of a Socket-served URL.
        assert_eq!(
            redact_urls_in(&format!(
                "remote~https_c++patch.socket.dev+patch+npm+left-pad+1.3.0+{TOKEN}+{UUID}+x.tgz"
            )),
            format!(
                "remote~https_c++patch.socket.dev+patch+npm+left-pad+1.3.0+<redacted>+{UUID}+x.tgz"
            )
        );
        // An edge names its target by key and its spec by the URL itself.
        assert_eq!(
            redact_urls_in(
                "edge `file~_d lp` (\"prod git+http://u:p@h/x.git#v1 \
                 git~git_phttp_c++u_cp@h+x.git~v1\") drifted"
            ),
            "edge `file~_d lp` (\"prod git+http://<redacted>@h/x.git#v1 \
             git~git_phttp_c++<redacted>@h+x.git~v1\") drifted"
        );
        // What wraps a quoted key is not part of it.
        assert_eq!(
            redact_urls_in("(remote~http_c++u_cp@h+x.tgz depends on it; `remote~http_c++u_cp@h+y.tgz`)"),
            "(remote~http_c++<redacted>@h+x.tgz depends on it; `remote~http_c++<redacted>@h+y.tgz`)"
        );
        // A legacy segment with a malformed escape keeps nothing after
        // its separator.
        let cut = "remote·http%3A§§<redacted> is outside vlt's node grammar";
        assert_eq!(
            redact_urls_in("remote·http%3A§§u%3Ap@h§x%ZZ is outside vlt's node grammar"),
            cut
        );
        // Read again (a refusal can pass the redactor twice), it stays.
        assert!(matches!(redact_urls_in(cut), Cow::Borrowed(_)));
    }

    #[test]
    fn a_vlt_dep_id_without_a_credential_is_left_alone() {
        for text in [
            "also installs left-pad from remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.3.0.tgz, a git",
            // An ssh login name is not a secret.
            "git~git_pssh_c++git@github.com+o+r.git~main",
            "git·git%2Bssh%3A§§git@github.com§o§r.git·main",
            // No URL at all.
            "from git~github_cfoo+left-pad~v1.3.0",
            "a modifier variant instance (~npm~left-pad@1.3.0~_croot_s_g_s#left-pad)",
            "file~.socket+vendor+npm+7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d+left-pad-1.3.0+node__modules+left-pad",
            // `__` is an escaped `_`, so this spells `a_c//b@c`.
            "a__c++b@c",
            // One `§`, and a colon with none, spell no `://`.
            "x%3A§u%3Ap@h and 100%3Ap@h",
            // A URL inside a query string is no lock key: it keeps its
            // own spelling, whatever its escapes decode to.
            "https://h/cb?next=https%3A%2F%2Fapp.example%2Fcaf%E9",
            "built with my_c++_toolchain in /srv/proj_c++/build",
        ] {
            assert!(matches!(redact_urls_in(text), Cow::Borrowed(_)), "{text}");
        }
    }

    /// The two spellings of one URL lose the same credentials: a key
    /// segment reads as the redacted URL, encoded.
    #[test]
    fn a_vlt_dep_id_is_redacted_as_the_url_it_spells() {
        let urls = [
            "git+https://ghp_TOKEN@github.com/o/r.git",
            "https://user:p%40ss@h.example:8443/a/b.tgz?X-Amz-Signature=abc&x=1#frag",
            "https://h/fetch?url=https://u:p@inner/x&apiKey=K",
            "http://u:p@[::1]:8080/x.tgz",
            "https://us_er:pa~ss@h/x.tgz",
            "git+ssh://git@github.com/o/r.git",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        ];
        for era in [DepIdEra::Tilde, DepIdEra::Legacy] {
            let d = era.delimiter();
            for url in urls {
                let shown = redact_urls_in(&format!("node remote{d}{}", encode_segment(url, era)))
                    .into_owned();
                let want = encode_segment(&redact_url(url), era)
                    .replace(&encode_segment(REDACTED, era), REDACTED);
                assert_eq!(shown, format!("node remote{d}{want}"), "{url}");
                assert_eq!(
                    decode_segment(&want, era).as_deref(),
                    Some(&*redact_url(url)),
                    "{url}: the key still decodes to the redacted URL"
                );
            }
        }
    }

    /// The `://` URLs are read first, so a credential that happens to
    /// hold a key's separator is still cut whole.
    #[test]
    fn a_credential_that_holds_a_dep_id_separator_is_cut_whole() {
        assert_eq!(
            redact_urls_in("https://us:p_c++x@y@host/z"),
            "https://<redacted>@host/z"
        );
        assert_eq!(
            redact_urls_in("https://h/x?token=abc_c++d@e_secret end"),
            "https://h/x?token=<redacted> end"
        );
    }
}
