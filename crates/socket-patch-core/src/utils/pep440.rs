//! PEP 440 version equality — the comparison pip, uv and Hatch apply to a
//! hand-written `name==X` pin — and the normalized spelling
//! (`normalize`) that uv.lock, wheel METADATA and PyPI record.
//!
//! The writers that rewrite a pin need to know whether `==X` selects
//! exactly the release being patched, and under PEP 440
//! that ignores case, leading zeros, trailing `.0` release segments and the
//! alternate pre/post/dev spellings (`1.16` == `1.16.0` == `01.16.0.0`,
//! `1.0RC1` == `1.0rc1` == `1.0-c1`). Arbitrary equality (`===`) is plain
//! string equality and is not handled here.

use std::cmp::Ordering;

use once_cell::sync::Lazy;
use regex::Regex;

/// The `packaging` reference grammar (`packaging.version.VERSION_PATTERN`).
static VERSION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?ix)^\s*
        v?
        (?:(?P<epoch>[0-9]+)!)?
        (?P<release>[0-9]+(?:\.[0-9]+)*)
        (?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|a|b|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
        (?:-(?P<post_n1>[0-9]+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?
        (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
        (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
        \s*$",
    )
    .expect("static PEP 440 regex is valid")
});

/// A numeric component with leading zeros stripped, so arbitrarily long
/// digit runs compare exactly without overflowing an integer.
fn number(digits: &str) -> String {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() { "0" } else { trimmed }.to_owned()
}

/// Drop trailing `0` release segments, keeping at least one.
fn trim_trailing_zeros(release: &mut Vec<String>) {
    while release.len() > 1 && release.last().is_some_and(|segment| segment == "0") {
        release.pop();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LocalPart {
    Number(String),
    Text(String),
}

/// A parsed version with every number's leading zeros stripped.
#[derive(Debug, PartialEq, Eq)]
struct Version {
    epoch: String,
    /// Release segments as written (`01.16.0` → `[1, 16, 0]`).
    release: Vec<String>,
    pre: Option<(&'static str, String)>,
    post: Option<String>,
    dev: Option<String>,
    local: Vec<LocalPart>,
}

fn parse(text: &str) -> Option<Version> {
    let captures = VERSION.captures(text)?;
    let digits = |name: &str| captures.name(name).map(|m| number(m.as_str()));
    let release = captures["release"].split('.').map(number).collect();
    let pre = captures.name("pre_l").map(|label| {
        let label = match label.as_str().to_ascii_lowercase().as_str() {
            "a" | "alpha" => "a",
            "b" | "beta" => "b",
            _ => "rc",
        };
        (label, digits("pre_n").unwrap_or_else(|| "0".into()))
    });
    let post = if captures.name("post_n1").is_some() {
        digits("post_n1")
    } else {
        captures
            .name("post_l")
            .map(|_| digits("post_n2").unwrap_or_else(|| "0".into()))
    };
    let dev = captures
        .name("dev_l")
        .map(|_| digits("dev_n").unwrap_or_else(|| "0".into()));
    let local = captures.name("local").map_or_else(Vec::new, |local| {
        local
            .as_str()
            .split(['-', '_', '.'])
            .map(|part| {
                if part.bytes().all(|byte| byte.is_ascii_digit()) {
                    LocalPart::Number(number(part))
                } else {
                    // `str.lower()`, as `packaging` does: `(?i)` lets
                    // `[a-z]` match U+212A KELVIN SIGN, which lowers to `k`.
                    LocalPart::Text(part.to_lowercase())
                }
            })
            .collect()
    });
    Some(Version {
        epoch: digits("epoch").unwrap_or_else(|| "0".into()),
        release,
        pre,
        post,
        dev,
        local,
    })
}

/// Whether `a` and `b` are the same version under PEP 440 (what `==a`
/// selects when `b` is the candidate, local labels included). An invalid
/// version on either side is never equal to anything: callers fail closed.
pub(crate) fn versions_equal(a: &str, b: &str) -> bool {
    match (parse(a), parse(b)) {
        (Some(mut a), Some(mut b)) => {
            // Equality ignores trailing `.0` release segments.
            trim_trailing_zeros(&mut a.release);
            trim_trailing_zeros(&mut b.release);
            a == b
        }
        _ => false,
    }
}

/// Whether `a` and `b` spell one release: the same text, or versions
/// equal under PEP 440. An installed copy's `Version:` is its build's
/// spelling (setuptools writes certifi's `2015.04.28` sdist as
/// `2015.4.28`) and a patch record's is the registry's, so the readers
/// that match a copy to a record ask this. The text is compared first
/// because a version that is not PEP 440 is still equal to itself. A
/// local build (`1.0+cpu`) is not its public release (`1.0`).
pub(crate) fn same_release(a: &str, b: &str) -> bool {
    a == b || versions_equal(a, b)
}

fn numeric_key(digits: &str) -> (usize, &str) {
    (digits.len(), digits)
}

impl Version {
    fn release_cmp(&self, other: &Self, len: usize) -> Ordering {
        fn segment(v: &Version, i: usize) -> &str {
            v.release.get(i).map_or("0", String::as_str)
        }
        numeric_key(&self.epoch)
            .cmp(&numeric_key(&other.epoch))
            .then_with(|| {
                (0..len)
                    .map(|i| numeric_key(segment(self, i)).cmp(&numeric_key(segment(other, i))))
                    .find(|order| !order.is_eq())
                    .unwrap_or(Ordering::Equal)
            })
    }

    fn suffix_cmp(&self, other: &Self) -> Ordering {
        // A dev release without a pre/post segment precedes even alpha.
        fn pre_key(v: &Version) -> (u8, &str, (usize, &str)) {
            match &v.pre {
                None if v.post.is_none() && v.dev.is_some() => (0, "", numeric_key("0")),
                Some((tag, n)) => (1, tag, numeric_key(n)),
                None => (2, "", numeric_key("0")),
            }
        }
        let post = self.post.as_deref().map(numeric_key);
        let other_post = other.post.as_deref().map(numeric_key);
        let dev = (self.dev.is_none(), self.dev.as_deref().map(numeric_key));
        let other_dev = (other.dev.is_none(), other.dev.as_deref().map(numeric_key));
        (pre_key(self), post, dev).cmp(&(pre_key(other), other_post, other_dev))
    }

    fn matches_clause(&self, clause: &str) -> bool {
        let Some(op) = ["==", "!=", "~=", "<=", ">=", "<", ">"]
            .into_iter()
            .find(|op| clause.starts_with(op))
        else {
            return false;
        };
        let text = &clause[op.len()..];
        let prefix = text.strip_suffix(".*");
        let Some(bound) = parse(prefix.unwrap_or(text)) else {
            return false;
        };
        if prefix.is_some() {
            let same = self.release_cmp(&bound, bound.release.len()).is_eq();
            return matches!(op, "==" | "!=") && (same == (op == "=="));
        }
        let release = self.release_cmp(&bound, self.release.len().max(bound.release.len()));
        // Rollback can respell only public specifiers. Candidate local
        // labels have no bearing on a comparison to a public bound.
        let order = release.then_with(|| self.suffix_cmp(&bound));
        match op {
            "==" => order.is_eq(),
            "!=" => !order.is_eq(),
            ">=" => order.is_ge(),
            "<=" => order.is_le(),
            "<" => {
                // For a stable upper bound uv excludes prereleases below
                // the final release. A dev build of a post-release is later.
                let before_final =
                    self.pre.is_some() || (self.dev.is_some() && self.post.is_none());
                order.is_lt()
                    && !(release.is_eq()
                        && before_final
                        && bound.pre.is_none()
                        && bound.dev.is_none())
            }
            ">" => {
                // Exclude post-releases of the bound itself. A later rc
                // or final version can have its own post-releases. Local
                // labels already compare equal to their public version.
                order.is_gt()
                    && !(release.is_eq()
                        && self.pre == bound.pre
                        && self.post.is_some()
                        && bound.post.is_none()
                        && bound.dev.is_none())
            }
            "~=" => {
                bound.release.len() >= 2
                    && order.is_ge()
                    && self.release_cmp(&bound, bound.release.len() - 1).is_eq()
            }
            _ => false,
        }
    }
}

/// An unreadable pin provides no evidence of a conflicting requirement.
pub(crate) fn admits_version(clauses: &[String], version: &str) -> Option<bool> {
    if clauses.is_empty() {
        return Some(true);
    }
    parse(version).map(|v| clauses.iter().all(|clause| v.matches_clause(clause)))
}

/// Prove two numeric release clauses disjoint. A wildcard covers its
/// whole prefix, a compatible release covers the prefix up to the last
/// component, and an exclusion can leave two ranges to check. Unknown
/// syntax, prereleases and overflow never exclude a marker branch.
pub(crate) fn disjoint_release_bounds(a: &str, b: &str) -> bool {
    use std::ops::Bound::{self, Excluded, Included, Unbounded};

    type Interval = (Bound<Version>, Bound<Version>);
    fn intervals(text: &str) -> Option<Vec<Interval>> {
        let text = text.trim();
        let op = ["==", "!=", "~=", ">=", "<=", ">", "<"]
            .into_iter()
            .find(|op| text.starts_with(op))?;
        let raw = text[op.len()..].trim();
        let prefix = raw.strip_suffix(".*");
        if prefix.is_some() && !matches!(op, "==" | "!=") {
            return None;
        }
        let value = prefix.unwrap_or(raw);
        if !value.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return None;
        }
        let v = parse(value)?;
        if prefix.is_some() || op == "~=" {
            let mut next = parse(value)?;
            if op == "~=" {
                next.release.pop();
            }
            let last = next.release.last_mut()?;
            *last = last.parse::<u64>().ok()?.checked_add(1)?.to_string();
            return Some(if op == "!=" {
                vec![(Unbounded, Excluded(v)), (Included(next), Unbounded)]
            } else {
                vec![(Included(v), Excluded(next))]
            });
        }
        Some(match op {
            "<" => vec![(Unbounded, Excluded(v))],
            "<=" => vec![(Unbounded, Included(v))],
            ">" => vec![(Excluded(v), Unbounded)],
            ">=" => vec![(Included(v), Unbounded)],
            "==" => vec![(Included(v), Included(parse(value)?))],
            "!=" => vec![
                (Unbounded, Excluded(v)),
                (Excluded(parse(value)?), Unbounded),
            ],
            _ => return None,
        })
    }

    fn before(end: &Bound<Version>, start: &Bound<Version>) -> bool {
        let (Included(x) | Excluded(x), Included(y) | Excluded(y)) = (end, start) else {
            return false;
        };
        match x.release_cmp(y, x.release.len().max(y.release.len())) {
            Ordering::Less => true,
            Ordering::Equal => matches!(end, Excluded(_)) || matches!(start, Excluded(_)),
            Ordering::Greater => false,
        }
    }

    let Some((left, right)) = intervals(a).zip(intervals(b)) else {
        return false;
    };
    left.iter().all(|(lo, hi)| {
        right
            .iter()
            .all(|(other_lo, other_hi)| before(hi, other_lo) || before(other_hi, lo))
    })
}

/// Whether `text` is a valid PEP 440 version.
pub(crate) fn is_valid(text: &str) -> bool {
    parse(text).is_some()
}

/// `text` in PEP 440's normalized form, as `str(packaging.version.Version)`
/// prints it and as uv.lock, wheel METADATA and PyPI record it: no leading
/// `v` or surrounding whitespace, a zero epoch dropped, leading zeros
/// dropped from every number (trailing `.0` release segments kept), the
/// canonical `a`/`b`/`rc`/`.post`/`.dev` spellings and a lowercased,
/// dot-separated local label (`1.0.0-RC1` → `1.0.0rc1`, `v01.02` → `1.2`,
/// `1.0+Local-01` → `1.0+local.1`). `None` when `text` is not valid PEP 440.
pub(crate) fn normalize(text: &str) -> Option<String> {
    let parsed = parse(text)?;
    let mut out = String::new();
    if parsed.epoch != "0" {
        out.push_str(&parsed.epoch);
        out.push('!');
    }
    out.push_str(&parsed.release.join("."));
    if let Some((label, n)) = &parsed.pre {
        out.push_str(label);
        out.push_str(n);
    }
    if let Some(n) = &parsed.post {
        out.push_str(".post");
        out.push_str(n);
    }
    if let Some(n) = &parsed.dev {
        out.push_str(".dev");
        out.push_str(n);
    }
    if !parsed.local.is_empty() {
        let local: Vec<&str> = parsed
            .local
            .iter()
            .map(|part| match part {
                LocalPart::Number(n) | LocalPart::Text(n) => n.as_str(),
            })
            .collect();
        out.push('+');
        out.push_str(&local.join("."));
    }
    Some(out)
}

/// Whether a whitespace-free specifier is an exact `==X` pin of `version`
/// under PEP 440. Wildcards (`==1.*`), arbitrary equality (`===`) and every
/// other operator are not.
pub(crate) fn is_exact_pin_of(specifier: &str, version: &str) -> bool {
    specifier
        .strip_prefix("==")
        .filter(|pinned| !pinned.starts_with('=') && !pinned.contains('*'))
        .is_some_and(|pinned| versions_equal(pinned, version))
}

/// The other spellings a registry may have published the pure release
/// `version` (digits and dots only) under, as PEP 440 equality reads them:
/// leading zeros dropped and the release padded with `.0` from its
/// trailing-zero-trimmed form up to at least three segments (`1.16` →
/// `1.16.0`; `1.16.0` → `1.16`; `01.16.0.0` → `1.16`, `1.16.0`). `version`
/// itself is not included; anything that is not a pure release has none.
pub(crate) fn equivalent_release_spellings(version: &str) -> Vec<String> {
    let valid = !version.is_empty()
        && version.split('.').all(|segment| {
            !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit())
        });
    if !valid {
        return Vec::new();
    }
    let segments: Vec<String> = version.split('.').map(number).collect();
    let mut trimmed = segments.clone();
    trim_trailing_zeros(&mut trimmed);
    let mut out = Vec::new();
    for len in trimmed.len()..=segments.len().max(3) {
        let mut release = trimmed.clone();
        release.resize(len, "0".to_string());
        let spelling = release.join(".");
        if spelling != version && !out.contains(&spelling) {
            out.push(spelling);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_bounds_must_prove_the_ranges_disjoint() {
        for (a, b, disjoint) in [
            ("<3.9", ">=3.9.0", true),
            ("<=3.9", ">=3.9", false),
            ("<=3.9", "> 3.9", true),
            ("<3.9", ">=3.10", true),
            ("<3.10", ">=3.9", false),
            ("<3.9", "<3.10", false),
            ("==3.9", "<3.9", true),
            ("==3.9", ">=3.9", false),
            ("==3.9.*", ">3.9", false),
            ("==3.8.*", ">=3.9", true),
            ("==3.8.*", ">=3.8.5", false),
            ("==3.8.*", "!=3.8.*", true),
            ("!=3.8.*", "==3.8.5", true),
            ("!=3.8.*", "==3.*", false),
            ("!=3.8.5", "==3.8.5", true),
            ("!=3.8.5", "==3.8.*", false),
            ("~=3.9", ">=4", true),
            ("~=3.9", "==3.13.*", false),
            ("~=3.9.1", ">=3.10", true),
            ("~=3.9.1", "<3.9.1", true),
            ("~=3.9.1", "<=3.9.1", false),
            ("~=3.9.1", "!=3.9.*", true),
            ("~=3", "<3", false),
            ("<3.9.*", ">=3.9", false),
            ("==18446744073709551615.*", "<3", false),
            ("<3.9", ">=3.9rc1", false),
            ("<3.9", ">=3..10", false),
        ] {
            assert_eq!(disjoint_release_bounds(a, b), disjoint, "{a} {b}");
            assert_eq!(disjoint_release_bounds(b, a), disjoint, "{b} {a}");
        }
    }

    #[test]
    fn check_restored_version_against_uv_clauses() {
        assert_eq!(admits_version(&[], ""), Some(true));
        assert_eq!(admits_version(&[">=1".into()], "bad"), None);
        for (version, spec, accepted) in [
            ("1.16.0", ">=1.15,<2", true),
            ("1.16.0", ">=1.17,<2", false),
            ("1.16.0", "!=1.16", false),
            ("1.16", "==1.16.0.*", true),
            ("1.16.0", "!=1.16.*", false),
            ("1.16.0", "==1.1.*", false),
            ("1.16.0", "~=1.15", true),
            ("1.16.0", "~=1.15.0", false),
            ("1.16.0+cpu", "==1.16", true),
            ("1.16.dev0", "<1.16a1", true),
            ("1.16rc1", "<1.16", false),
            ("1.16b12", ">1.16b9", true),
            ("1.16.post1", ">1.16", false),
            ("1.16.post1", ">1.16.post0", true),
            ("1.16.post1.dev1", "<=1.16.post1", true),
            // Checked with uv 0.11.19 resolving local wheels via
            // `uv pip install --dry-run --prerelease allow --no-index`.
            ("1.16.post1", ">1.16rc1", true),
            ("1.16rc2.post1", ">1.16rc1", true),
            ("1.16rc1.post1", ">1.16rc1", false),
            ("1.16rc1.post1", ">1.16rc1.dev1", true),
            ("1.16+cpu", ">1.16rc1", true),
            ("1.16+cpu", ">1.16", false),
            ("1.16+cpu", "!=1.16", false),
            ("1.16+cpu", "<=1.16", true),
            ("1.16rc1", ">=1.15", true),
            ("1.16rc1", "<=1.16", true),
            ("1.16rc1", ">=1.16", false),
            ("1.16.post0.dev1", "<1.16.post1", true),
            ("1.16.post1.dev1", "<1.16.post1", true),
            ("1.16rc1", "<1.16.post1", false),
            ("1!1.2", "==1.*", false),
            (
                "1234567891234567890123456789",
                ">999999999999999999999",
                true,
            ),
        ] {
            let clauses: Vec<_> = spec.split(',').map(str::to_string).collect();
            assert_eq!(
                admits_version(&clauses, version),
                Some(accepted),
                "{version} {spec}"
            );
        }
    }

    #[test]
    fn equal_spellings_of_one_release() {
        for (a, b) in [
            ("1.16", "1.16.0"),
            ("1.16.0.0", "1.16.0"),
            ("01.16.0", "1.16.0"),
            ("v1.16.0", "1.16.0"),
            (" 1.16.0 ", "1.16.0"),
            ("0!1.16", "1.16.0"),
            ("1.0RC1", "1.0rc1"),
            ("1.0-c1", "1.0rc1"),
            ("1.0.preview2", "1.0rc2"),
            ("1.0alpha", "1.0a0"),
            ("1.0-beta.3", "1.0b3"),
            ("1.0-1", "1.0.post1"),
            ("1.0rev", "1.0.post0"),
            ("1.0_r2", "1.0.post2"),
            ("1.0DEV", "1.0.dev0"),
            ("1.0+Ubuntu-01", "1.0+ubuntu.1"),
            ("2026.00010.0", "2026.10"),
            ("99999999999999999999999.0", "99999999999999999999999"),
        ] {
            assert!(versions_equal(a, b), "{a} == {b}");
            assert!(versions_equal(b, a), "{b} == {a}");
        }
    }

    #[test]
    fn different_releases_and_invalid_versions_are_not_equal() {
        for (a, b) in [
            ("1.16.1", "1.16.0"),
            ("1.16", "1.1.6"),
            ("1.0", "1.0rc1"),
            ("1.0a1", "1.0b1"),
            ("1.0.post1", "1.0"),
            ("1.0.dev1", "1.0"),
            ("1!1.0", "1.0"),
            ("1.0+local", "1.0"),
            ("1.0", "1.0+local"),
            ("1.*", "1.0"),
            ("", ""),
            ("not-a-version", "not-a-version"),
            ("1.0 extra", "1.0"),
        ] {
            assert!(!versions_equal(a, b), "{a} != {b}");
        }
    }

    #[test]
    fn equivalent_release_spellings_pad_and_trim() {
        assert_eq!(equivalent_release_spellings("1.16"), ["1.16.0"]);
        assert_eq!(equivalent_release_spellings("1.16.0"), ["1.16"]);
        assert_eq!(equivalent_release_spellings("1.16.0.0"), ["1.16", "1.16.0"]);
        assert_eq!(equivalent_release_spellings("01.16.0"), ["1.16", "1.16.0"]);
        assert_eq!(equivalent_release_spellings("2"), ["2.0", "2.0.0"]);
        assert!(equivalent_release_spellings("2.8.2").is_empty());
        for other in [
            "1.0rc1",
            "2.9.0.post0",
            "1.0+local",
            "",
            "1..2",
            "v1.0",
            "1.*",
        ] {
            assert!(equivalent_release_spellings(other).is_empty(), "{other}");
        }
        for version in ["1.16", "1.16.0.0", "01.16.0"] {
            for spelling in equivalent_release_spellings(version) {
                assert!(versions_equal(version, &spelling), "{version} {spelling}");
            }
        }
    }

    /// What `str(packaging.version.Version(v))` prints, which is what
    /// uv.lock, wheel METADATA and PyPI record.
    #[test]
    fn normalize_matches_packaging() {
        for (raw, normalized) in [
            ("1.0.0-RC1", "1.0.0rc1"),
            ("1.0.0RC1", "1.0.0rc1"),
            ("v1.2", "1.2"),
            ("V1.2", "1.2"),
            ("01.02.0", "1.2.0"),
            ("2026.01.05", "2026.1.5"),
            ("1.0.0+Local.1", "1.0.0+local.1"),
            ("1.0.0+Local.Build", "1.0.0+local.build"),
            ("1.0+Ubuntu-01", "1.0+ubuntu.1"),
            ("1.0+abc.007", "1.0+abc.7"),
            ("1.0+\u{212A}8s", "1.0+k8s"),
            ("1.0.post0", "1.0.post0"),
            ("1.0-post.1", "1.0.post1"),
            ("1.0-1", "1.0.post1"),
            ("1.0rev", "1.0.post0"),
            ("1.0_r2", "1.0.post2"),
            ("1.0.0-beta.1", "1.0.0b1"),
            ("1.0.0-rc.2", "1.0.0rc2"),
            ("1.0.0-dev.3", "1.0.0.dev3"),
            ("1.0DEV", "1.0.dev0"),
            ("1.0alpha", "1.0a0"),
            ("1.0-c1", "1.0rc1"),
            ("1.0.preview2", "1.0rc2"),
            ("1.0a1.post2.dev3", "1.0a1.post2.dev3"),
            ("0!1.0", "1.0"),
            ("00!1.0", "1.0"),
            ("2!1.0", "2!1.0"),
            ("1.16.0.0", "1.16.0.0"),
            (" 1.2.0 ", "1.2.0"),
            ("99999999999999999999999.0", "99999999999999999999999.0"),
        ] {
            assert_eq!(normalize(raw).as_deref(), Some(normalized), "{raw}");
            assert!(versions_equal(raw, normalized), "{raw} == {normalized}");
        }
        for invalid in ["", "not-a-version", "1.0 extra", "1.*", "1..2"] {
            assert_eq!(normalize(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn exact_pin_spellings() {
        assert!(is_exact_pin_of("==1.16", "1.16.0"));
        assert!(is_exact_pin_of("==1.16.0.0", "1.16.0"));
        assert!(is_exact_pin_of("==01.16.0", "1.16.0"));
        assert!(!is_exact_pin_of("===1.16.0", "1.16.0"));
        assert!(!is_exact_pin_of("==1.16.*", "1.16.0"));
        assert!(!is_exact_pin_of(">=1.16.0", "1.16.0"));
        assert!(!is_exact_pin_of("~=1.16.0", "1.16.0"));
        assert!(!is_exact_pin_of("==1.15", "1.16.0"));
        assert!(!is_exact_pin_of("1.16.0", "1.16.0"));
        assert!(is_valid("1.17.0"));
        assert!(is_valid("0!1.16"));
        assert!(!is_valid("not a version"));
    }
}
