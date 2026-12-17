//! One purl identity: when two purl spellings name the same package release.
//!
//! The same release reaches the CLI under several spellings: the patches API
//! percent-encodes (`pkg:npm/%40scope/x@1`, `pkg:golang/…@v1.0.0%2Bincompatible`)
//! and decorates (`?artifact_id=…`, `#subpath`), crawlers and lockfiles use
//! the literal on-disk names (`pkg:nuget/newtonsoft.json` from the NuGet
//! global cache, `pkg:nuget/Newtonsoft.Json` from the API), PyPI names
//! arrive in any PEP 503 spelling (`typing_extensions` / `typing-extensions`),
//! and a composer release has a pretty tag, a padded SBOM form and a `v`
//! prefix (`3.0.2` / `3.0.2.0` / `v3.0.2`).
//!
//! Every "is this the same package" comparison goes through this module:
//!
//! - [`canonical_base_purl`] is the canonical *spelling*: safe to show and
//!   to carry in reports (VEX product purls), but composer versions keep
//!   their spelling.
//! - [`PurlKey`] is the *identity*: [`canonical_base_purl`] plus the composer
//!   release identity, so two purls are the same package release exactly
//!   when their keys are equal. Use it for every map key, set membership and
//!   equality test; [`PurlKey::qualified`] when a release variant
//!   (`?artifact_id=`, `?platform=`) must still be told apart.
//!
//! Neither form is ever used to build a filesystem path or a download URL:
//! a `%2f` decoding into a name can at worst make two distinct purls compare
//! equal, never change where something is written.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use crate::crawlers::python_crawler::{canonicalize_pypi_name, is_canonical_pypi_name};
use crate::crawlers::Ecosystem;
use crate::utils::composer_version::composer_version_key;
use crate::utils::purl::{fold_cargo_name, normalize_purl, strip_purl_qualifiers};
use crate::vendor::nuget_feed::normalize_nuget_version;

/// The canonical spelling of a purl's package release: surrounding
/// whitespace trimmed, qualifiers and subpath stripped, components
/// percent-decoded, the type lowercased, and the name folded where the
/// ecosystem's own resolution is insensitive:
///
/// - `pypi`: PEP 503 (case, and runs of `-`/`_`/`.` become one `-`);
/// - `nuget`: case (name and version — NuGet compares both
///   case-insensitively);
/// - `composer`: name case (`vendor/name`); the version keeps its spelling,
///   since a `dev-` branch name is case-sensitive;
/// - `cargo`: name case and `_`/`-` ([`fold_cargo_name`]), as crates.io
///   compares crate names (`lazy_static` / `lazy-static`, `Inflector` /
///   `inflector`); the version keeps its spelling.
///
/// Every other ecosystem keeps its spelling: npm forbids uppercase, and
/// Maven groups and Go module paths are case-sensitive.
///
/// Composer (`3.0.2` vs `3.0.2.0`) and NuGet (`13.0.3` vs `13.0.3.0`)
/// release spellings still differ here; compare with [`PurlKey`], which
/// folds them.
pub fn canonical_base_purl(purl: &str) -> String {
    canonical_base(purl).into_owned()
}

fn canonical_base(purl: &str) -> Cow<'_, str> {
    // Scans key thousands of crawled purls, nearly all already canonical:
    // skip the rebuild for those (#1606, #1607).
    if is_canonical_base(purl) {
        return Cow::Borrowed(purl);
    }
    Cow::Owned(rebuild_canonical_base_purl(purl))
}

/// A true result guarantees [`canonical_base_purl`] keeps this spelling.
/// Otherwise run the full normalization, which can still return the same
/// text (for example, a mixed-case Composer branch).
fn is_canonical_base(purl: &str) -> bool {
    // A byte scan: these are ASCII, and no multi-byte UTF-8 sequence
    // contains an ASCII byte. Matching chars costs a decode per char.
    if purl.trim().len() != purl.len() || purl.bytes().any(|b| matches!(b, b'?' | b'#' | b'%')) {
        return false;
    }
    let Some((ty, tail)) = purl
        .strip_prefix("pkg:")
        .and_then(|rest| rest.split_once('/'))
    else {
        return true;
    };
    if ty.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    match ty {
        "cargo" => {
            let name = tail
                .rsplit_once('@')
                .filter(|(n, _)| !n.is_empty())
                .map_or(tail, |(n, _)| n);
            !name.bytes().any(|b| b == b'_' || b.is_ascii_uppercase())
        }
        "pypi" => {
            let name = tail.rsplit_once('@').map_or(tail, |(n, _)| n);
            !name.is_empty() && is_canonical_pypi_name(name)
        }
        // Send non-ASCII names through Unicode case folding. An uppercase
        // composer branch also takes the full path to preserve its case.
        "nuget" | "composer" => tail
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_uppercase()),
        _ => true,
    }
}

fn rebuild_canonical_base_purl(purl: &str) -> String {
    let base = normalize_purl(strip_purl_qualifiers(purl.trim()));
    let Some(rest) = base.strip_prefix("pkg:") else {
        return base.into_owned();
    };
    let Some((ty, tail)) = rest.split_once('/') else {
        return base.into_owned();
    };
    let ty = ty.to_ascii_lowercase();
    let (name, version) = match tail.rsplit_once('@').filter(|(name, _)| !name.is_empty()) {
        Some((name, version)) => (name, Some(version)),
        None => (tail, None),
    };
    let name = match ty.as_str() {
        "pypi" => canonicalize_pypi_name(name),
        "cargo" => fold_cargo_name(name).into_owned(),
        "nuget" | "composer" => name.to_lowercase(),
        _ => return format!("pkg:{ty}/{tail}"),
    };
    match version {
        Some(version) if ty == "nuget" => format!("pkg:{ty}/{name}@{}", version.to_lowercase()),
        Some(version) => format!("pkg:{ty}/{name}@{version}"),
        None => format!("pkg:{ty}/{name}"),
    }
}

/// The identity of a purl's package release; equal for exactly the
/// spellings that name the same release. See the [module docs](self).
///
/// The string form is [`canonical_base_purl`], with the version replaced by
/// its release identity where the ecosystem defines one:
///
/// - a composer `pkg:composer/<vendor>/<name>@<version>`:
///   [`composer_version_key`] (`v3.0.2` → `3.0.2.0`);
/// - a NuGet `pkg:nuget/<id>@<version>`: [`normalize_nuget_version`], the
///   `NuGetVersion.ToNormalizedString()` form the vendored backend, upstream
///   restore and the lock's `resolved` field use (`13.0.3.0` → `13.0.3`,
///   build metadata dropped).
///
/// It contains no internal sentinels, so rollout and policy reports may show
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PurlKey(String);

impl PurlKey {
    /// The key of `purl`'s package release; qualifiers and subpath are
    /// ignored, so every release variant of one `name@version` shares it.
    pub fn new(purl: &str) -> Self {
        PurlKey(release_identity(purl).into_owned())
    }

    /// [`PurlKey::new`] followed by `purl`'s verbatim `?qualifiers` /
    /// `#subpath`: one release *variant* (a wheel vs its sdist, a gem
    /// platform). Two spellings of the same qualified purl share it; two
    /// variants of one release do not.
    pub fn qualified(purl: &str) -> Self {
        let purl = purl.trim();
        let suffix = purl.find(['?', '#']).map_or("", |i| &purl[i..]);
        let mut key = Self::new(purl).0;
        key.push_str(suffix);
        PurlKey(key)
    }

    /// Whether `a` and `b` name the same package release.
    pub fn same(a: &str, b: &str) -> bool {
        a == b || release_identity(a) == release_identity(b)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }

    /// The key split into its package (`pkg:npm/@scope/x`) and its version
    /// (`1.2.3`); `None` for a key with no version or no name.
    pub fn package_and_version(&self) -> Option<(&str, &str)> {
        let coordinate = self.0.strip_prefix("pkg:")?.split_once('/')?.1;
        let at = coordinate.rfind('@').filter(|&at| at > 0)?;
        let split = self.0.len() - coordinate.len() + at;
        let (package, version) = (&self.0[..split], &self.0[split + 1..]);
        (!version.is_empty()).then_some((package, version))
    }

    /// `other`'s version when it is another release of this key's package:
    /// the same package (type, namespace and name, compared as keys
    /// compare them) and a different release. `None` for the same release,
    /// under PEP 440 equality for PyPI (`1.16` and `1.16.0`), and for
    /// another package.
    pub fn other_release<'a>(&self, other: &'a PurlKey) -> Option<&'a str> {
        let (package, version) = self.package_and_version()?;
        let (other_package, other_version) = other.package_and_version()?;
        if package != other_package || one_release(package, version, other_version) {
            return None;
        }
        Some(other_version)
    }

    /// Whether `releases` holds this key's release: the key itself, or a
    /// key of the same package that [`Self::other_release`] does not call
    /// another release. A key keeps a PyPI version's spelling, and a
    /// lockfile spells a pin as the user wrote it (`six==1.16` for the
    /// registry's `1.16.0`), so the set can hold the release under a key
    /// that is not equal to this one.
    ///
    /// The membership test for a patch record against what a project
    /// resolves or has installed: a record is kept, and is a lockfile-only
    /// skip, for exactly the releases the stale rule does not call
    /// another version.
    pub fn held_by(&self, releases: &HashSet<PurlKey>) -> bool {
        if releases.contains(self) {
            return true;
        }
        let Some((package, version)) = self.package_and_version() else {
            return false;
        };
        // Every other ecosystem's key is its release: nothing to look for.
        Ecosystem::from_purl(package) == Some(Ecosystem::Pypi)
            && releases.iter().any(|held| {
                held.package_and_version()
                    .is_some_and(|(held_package, held_version)| {
                        held_package == package && one_release(package, version, held_version)
                    })
            })
    }
}

/// Whether two versions of `package`, as its keys spell them, are one
/// release: the same text or, for PyPI, equal under PEP 440 (`1.16` and
/// `1.16.0`), which a key does not fold.
fn one_release(package: &str, version: &str, other: &str) -> bool {
    version == other
        || (Ecosystem::from_purl(package) == Some(Ecosystem::Pypi)
            && crate::utils::pep440::versions_equal(version, other))
}

impl fmt::Display for PurlKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PurlKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Borrow the input when its spelling is already the release identity.
fn release_identity(purl: &str) -> Cow<'_, str> {
    let base = canonical_base(purl);
    match composer_identity(&base).or_else(|| nuget_identity(&base)) {
        Some(key) => Cow::Owned(key),
        None => base,
    }
}

/// `pkg:nuget/<id>@<normalized version>` for a canonical NuGet base with an
/// id and a version; `None` for anything else.
fn nuget_identity(canonical: &str) -> Option<String> {
    let rest = canonical.strip_prefix("pkg:nuget/")?;
    let (id, version) = rest.rsplit_once('@')?;
    if id.is_empty() || version.is_empty() {
        return None;
    }
    Some(format!(
        "pkg:nuget/{id}@{}",
        normalize_nuget_version(version)
    ))
}

/// `pkg:composer/<vendor>/<name>@<release identity>` for a canonical
/// composer base with a `vendor/name` coordinate and a version; `None` for
/// anything else (which then keys as its canonical spelling).
fn composer_identity(canonical: &str) -> Option<String> {
    let rest = canonical.strip_prefix("pkg:composer/")?;
    let (name, version) = rest.rsplit_once('@')?;
    let (vendor, package) = name.split_once('/')?;
    if vendor.is_empty() || package.is_empty() || package.contains('/') || version.is_empty() {
        return None;
    }
    Some(format!(
        "pkg:composer/{name}@{}",
        composer_version_key(version)
    ))
}

/// `pkg:pypi/<name>@<v>` purls for every other spelling of `purl`'s pure
/// release (`@1.16` → `@1.16.0`, see
/// [`crate::utils::pep440::equivalent_release_spellings`]): the lockfile
/// spells a pin as the user wrote it (`six==1.16`), while the patch API
/// keys the release as the registry published it (#604). Empty for any
/// other purl.
pub fn pypi_equivalent_purls(purl: &str) -> Vec<String> {
    let canonical = canonical_base(purl);
    let Some((name, version)) = canonical
        .strip_prefix("pkg:pypi/")
        .and_then(|rest| rest.rsplit_once('@'))
    else {
        return Vec::new();
    };
    crate::utils::pep440::equivalent_release_spellings(version)
        .into_iter()
        .map(|spelling| format!("pkg:pypi/{name}@{spelling}"))
        .collect()
}

/// Whether two PyPI purls name the same release under PEP 440 equality
/// (`@1.16` and `@1.16.0`), the way pip resolves an `==` pin. `false` for
/// anything that is not two PyPI purls of one (PEP 503) name.
pub fn pypi_same_release(a: &str, b: &str) -> bool {
    fn split(purl: &str) -> Option<(&str, &str)> {
        purl.strip_prefix("pkg:pypi/")?.rsplit_once('@')
    }
    let (a, b) = (canonical_base(a), canonical_base(b));
    match (split(&a), split(&b)) {
        (Some((name_a, version_a)), Some((name_b, version_b))) => {
            name_a == name_b && crate::utils::pep440::versions_equal(version_a, version_b)
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "purl_key_nuget_vendor_tests.rs"]
mod nuget_vendor_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::composer_version::composer_versions_equivalent;

    #[test]
    fn a_key_splits_into_package_and_version() {
        let split = |purl: &str| {
            PurlKey::new(purl)
                .package_and_version()
                .map(|(package, version)| (package.to_string(), version.to_string()))
        };
        let pair = |package: &str, version: &str| Some((package.to_string(), version.to_string()));
        assert_eq!(
            split("pkg:npm/left-pad@1.3.0"),
            pair("pkg:npm/left-pad", "1.3.0")
        );
        assert_eq!(
            split("pkg:npm/%40scope/x@1.0.0?artifact_id=a"),
            pair("pkg:npm/@scope/x", "1.0.0")
        );
        assert_eq!(
            split("pkg:maven/org.example/lib@2.1"),
            pair("pkg:maven/org.example/lib", "2.1")
        );
        // No version, or a scope's `@` alone: nothing to split.
        assert_eq!(split("pkg:npm/left-pad"), None);
        assert_eq!(split("pkg:npm/@scope/x"), None);
        assert_eq!(split("pkg:npm/left-pad@"), None);
        assert_eq!(split("not a purl"), None);
    }

    /// A set holds a key's release under the key itself and, for PyPI,
    /// under any PEP 440 spelling of its version; never under another
    /// release, another package, or another ecosystem's respelling. It
    /// holds exactly what `other_release` does not call another release.
    #[test]
    fn a_set_holds_a_release_under_every_spelling_the_stale_rule_folds() {
        let set = |purls: &[&str]| -> HashSet<PurlKey> {
            purls.iter().map(|purl| PurlKey::new(purl)).collect()
        };
        for (record, held, expected) in [
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six@1.16.0", true),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/Six@1.16", true),
            (
                "pkg:pypi/six@1.16.0?artifact_id=sdist",
                "pkg:pypi/six@1.16",
                true,
            ),
            ("pkg:pypi/six@1.16", "pkg:pypi/six@1.16.0.0", true),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six@01.16.0", true),
            ("pkg:pypi/six@1.16.0rc1", "pkg:pypi/six@1.16RC1", true),
            ("pkg:pypi/six@1.16.0.post1", "pkg:pypi/six@1.16.0-1", true),
            ("pkg:pypi/six@1!1.16.0", "pkg:pypi/six@1!1.16", true),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six@1.15.0", false),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six@1.16.0rc1", false),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six@1.16.0.post1", false),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/sixer@1.16", false),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six@not-a-version", false),
            ("pkg:pypi/six@1.16.0", "pkg:pypi/six", false),
            ("pkg:pypi/six", "pkg:pypi/six", true),
            ("pkg:pypi/six", "pkg:pypi/six@1.16.0", false),
            // Only PyPI: an npm or Cargo key is its release.
            ("pkg:npm/six@1.16.0", "pkg:npm/six@1.16", false),
            ("pkg:cargo/six@1.16.0", "pkg:cargo/six@1.16", false),
            ("pkg:npm/six@1.16.0", "pkg:pypi/six@1.16.0", false),
            // Composer and NuGet fold in the key itself.
            (
                "pkg:composer/psr/log@3.0.2.0",
                "pkg:composer/psr/log@v3.0.2",
                true,
            ),
            (
                "pkg:nuget/Newtonsoft.Json@13.0.3.0",
                "pkg:nuget/newtonsoft.json@13.0.3",
                true,
            ),
        ] {
            let key = PurlKey::new(record);
            let releases = set(&["pkg:npm/left-pad@1.3.0", held, "pkg:pypi/idna@3.7"]);
            assert_eq!(key.held_by(&releases), expected, "{record} in {held}");
            let held = PurlKey::new(held);
            if let (Some((package, _)), Some((held_package, _))) =
                (key.package_and_version(), held.package_and_version())
            {
                assert_eq!(
                    package == held_package && key.other_release(&held).is_none(),
                    expected,
                    "{record} against {held}, as the stale rule reads them"
                );
            }
        }
        assert!(!PurlKey::new("pkg:pypi/six@1.16.0").held_by(&set(&[])));
    }

    #[test]
    fn other_release_names_another_version_of_the_same_package() {
        let other = |a: &str, b: &str| {
            PurlKey::new(a)
                .other_release(&PurlKey::new(b))
                .map(str::to_string)
        };
        assert_eq!(
            other("pkg:npm/a@1.0.0", "pkg:npm/a@2.0.0").as_deref(),
            Some("2.0.0")
        );
        // The same release, in any spelling, is not another one.
        assert_eq!(other("pkg:npm/a@1.0.0", "pkg:npm/a@1.0.0?x=y"), None);
        assert_eq!(other("pkg:pypi/six@1.16", "pkg:pypi/Six@1.16.0"), None);
        assert_eq!(
            other(
                "pkg:composer/psr/log@3.0.2",
                "pkg:composer/psr/log@v3.0.2.0"
            ),
            None
        );
        assert_eq!(
            other(
                "pkg:nuget/Newtonsoft.Json@13.0.3",
                "pkg:nuget/newtonsoft.json@13.0.3.0"
            ),
            None
        );
        // Names fold as keys fold them.
        assert_eq!(
            other(
                "pkg:pypi/typing_extensions@4.0.0",
                "pkg:pypi/typing-extensions@4.12.2"
            )
            .as_deref(),
            Some("4.12.2")
        );
        // Another package, or another ecosystem's package of the same name.
        assert_eq!(other("pkg:npm/a@1.0.0", "pkg:npm/ab@2.0.0"), None);
        assert_eq!(other("pkg:npm/a@1.0.0", "pkg:pypi/a@2.0.0"), None);
        assert_eq!(other("pkg:npm/a@1.0.0", "pkg:npm/@scope/a@2.0.0"), None);
        // Nothing to compare without a version on both sides.
        assert_eq!(other("pkg:npm/a", "pkg:npm/a@2.0.0"), None);
        assert_eq!(other("pkg:npm/a@1.0.0", "pkg:npm/a"), None);
    }

    #[test]
    fn canonical_fast_path_matches_the_rebuild() {
        for purl in [
            "pkg:npm/left-pad@1.3.0",
            "pkg:npm/@scope/name@1.0.0",
            "pkg:npm/%40scope/name@1.0.0",
            "pkg:NPM/left-pad@1.3.0",
            "pkg:Npm/left-pad@1.3.0",
            " pkg:npm/left-pad@1.3.0",
            "pkg:npm/left-pad@1.3.0\n",
            "pkg:npm/left-pad@1.3.0?vcs_url=x",
            "pkg:golang/github.com/Foo/Bar@v1.0.0#cmd/tool",
            "pkg:pypi/typing-extensions@4.1RC2",
            "pkg:pypi/six",
            "pkg:pypi/x--y@1.0",
            "pkg:pypi/x._y@1.0",
            "pkg:pypi/ six @1.0",
            "pkg:pypi/@F_OO",
            "pkg:pypi/Δ@1.0",
            "pkg:pypi/Six@1.16",
            "pkg:PyPI/six@1.16",
            "pkg:nuget/newtonsoft.json@13.0.3",
            "pkg:nuget/αΒ@1.0-Β",
            "pkg:nuget/Newtonsoft.Json@13.0.3",
            "pkg:composer/vendor/name@dev-Main",
            "pkg:composer/vendor/name@v1.0",
            "pkg:composer/Vendor/Name@v1.0",
            "pkg:maven/org.Example/Lib@1.0",
            "pkg:gem/nokogiri@1.16.5",
            "pkg:cargo/serde@1.0.0",
            "pkg:cargo/lazy_static@1.4.0",
            "pkg:cargo/Inflector@0.11.4-RC1",
            "pkg:cargo/@A_B",
            "pkg:cargo/Inflector@0.11.4",
            "pkg:Cargo/serde@1.0.0",
            "pkg:npm/caf\u{e9}@1.0.0",
            "pkg:npm/caf\u{e9}%41@1.0.0",
            "pkg:npm/\u{2603}@1.0.0?x=\u{e9}",
            "pkg:npm/no-version",
            "pkg:npm/@scope",
            "pkg:npm",
            "not-a-purl",
            "",
        ] {
            assert_eq!(
                canonical_base_purl(purl),
                rebuild_canonical_base_purl(purl),
                "{purl:?}"
            );
        }
    }

    #[test]
    fn canonical_base_purl_folds_only_insensitive_ecosystems() {
        assert_eq!(
            canonical_base_purl("pkg:pypi/Python_Dateutil@2.8.2?artifact_id=py3-none-any-whl"),
            "pkg:pypi/python-dateutil@2.8.2"
        );
        assert_eq!(
            canonical_base_purl("pkg:npm/%40scope/Name@1.0.0"),
            "pkg:npm/@scope/Name@1.0.0"
        );
        assert_eq!(
            canonical_base_purl("pkg:nuget/Newtonsoft.Json@13.0.1-Beta"),
            "pkg:nuget/newtonsoft.json@13.0.1-beta"
        );
        assert_eq!(
            canonical_base_purl("pkg:cargo/lazy_static@1.4.0"),
            "pkg:cargo/lazy-static@1.4.0"
        );
        assert_eq!(
            canonical_base_purl("pkg:cargo/Inflector@0.11.4-RC1"),
            "pkg:cargo/inflector@0.11.4-RC1"
        );
        assert!(PurlKey::same(
            "pkg:cargo/lazy_static@1.4.0",
            "pkg:cargo/lazy-static@1.4.0"
        ));
        assert!(PurlKey::same(
            "pkg:cargo/Inflector@0.11.4",
            "pkg:cargo/inflector@0.11.4"
        ));
        assert!(!PurlKey::same(
            "pkg:cargo/lazy_static@1.4.0",
            "pkg:cargo/lazy-static@1.4.1"
        ));
        assert_eq!(
            canonical_base_purl("pkg:composer/Monolog/Monolog@dev-Main"),
            "pkg:composer/monolog/monolog@dev-Main"
        );
        assert_eq!(
            canonical_base_purl("pkg:gem/nokogiri@1.16.5?platform=java"),
            "pkg:gem/nokogiri@1.16.5"
        );
        assert_eq!(
            canonical_base_purl("pkg:golang/github.com/Foo/bar@v1.0.0#sub/dir"),
            "pkg:golang/github.com/Foo/bar@v1.0.0"
        );
        assert_eq!(
            canonical_base_purl("pkg:Maven/Org.Foo/Bar@1.0"),
            "pkg:maven/Org.Foo/Bar@1.0"
        );
        assert_eq!(canonical_base_purl("pkg:pypi/Foo_Bar"), "pkg:pypi/foo-bar");
        assert_eq!(canonical_base_purl(" not-a-purl "), "not-a-purl");
    }

    #[test]
    fn composer_identity_bridges_padding_prefix_case_and_encoding() {
        for purl in [
            "pkg:composer/psr/log@3.0.2",
            "pkg:composer/psr/log@v3.0.2",
            "pkg:composer/psr/log@3.0.2.0",
            "pkg:composer/Psr/Log@3.0.2",
            "pkg:composer/psr/log@3.0.2.0?repository_url=https://repo.packagist.org",
            "pkg:composer/psr/log@3.0.2#src",
            "pkg:composer/psr/log@3.0.2%2Bbuild.5",
        ] {
            assert_eq!(
                PurlKey::new(purl).as_str(),
                "pkg:composer/psr/log@3.0.2.0",
                "{purl}"
            );
        }
        assert_eq!(
            PurlKey::new("pkg:composer/symfony/http-kernel@v8.1.0-rc.1").as_str(),
            "pkg:composer/symfony/http-kernel@8.1.0.0-RC1"
        );
        assert!(PurlKey::same(
            "pkg:composer/acme/dated@20231001.0.0.0",
            "pkg:composer/acme/dated@20231001"
        ));
        assert!(!PurlKey::same(
            "pkg:composer/psr/log@3.0.2",
            "pkg:composer/psr/log@3.0.20"
        ));
        assert!(!PurlKey::same(
            "pkg:composer/psr/log@3.0.2",
            "pkg:composer/psr/cache@3.0.2"
        ));
        assert!(!PurlKey::same(
            "pkg:composer/psr/log@1.0.0-RC1",
            "pkg:composer/psr/log@1.0.0"
        ));
        // A dev branch name is case-sensitive.
        assert!(!PurlKey::same(
            "pkg:composer/psr/log@dev-Feature",
            "pkg:composer/psr/log@dev-feature"
        ));
        // Only composer and NuGet get release identity; other types stay
        // version-exact.
        assert!(!PurlKey::same("pkg:npm/x@1.0", "pkg:npm/x@1.0.0.0"));
        // Malformed composer coordinates key as their canonical spelling.
        assert_eq!(
            PurlKey::new("pkg:composer/log@1.0.0").as_str(),
            "pkg:composer/log@1.0.0"
        );
        assert_eq!(
            PurlKey::new("pkg:composer/a/b/c@1.0.0").as_str(),
            "pkg:composer/a/b/c@1.0.0"
        );
    }

    /// #1202: NuGet's package identity is the normalized version, the one
    /// the vendored backend wires (`locked_at`, the feed leaf) and the lock
    /// records as `resolved`. A 4-part `packages.config` spelling, a padded
    /// or zero-led segment, a pre-release case variant and build metadata
    /// all name the same release.
    #[test]
    fn nuget_version_spellings_share_the_normalized_key() {
        for (a, b) in [
            ("pkg:nuget/A@1.0.0.0", "pkg:nuget/a@1.0.0"),
            (
                "pkg:nuget/Newtonsoft.Json@13.0.3.0",
                "pkg:nuget/newtonsoft.json@13.0.3",
            ),
            ("pkg:nuget/A@1.0", "pkg:nuget/A@1.0.0"),
            ("pkg:nuget/A@1.02.3", "pkg:nuget/A@1.2.3"),
            ("pkg:nuget/A@1.0.0-RC1", "pkg:nuget/a@1.0.0-rc1"),
            ("pkg:nuget/A@1.0.0+build.5", "pkg:nuget/A@1.0.0"),
            ("pkg:nuget/A@1.0.0%2Bbuild.5", "pkg:nuget/A@1.0.0"),
            ("pkg:nuget/A@1.0.0.0?repository_url=x", "pkg:nuget/A@1.0.0"),
        ] {
            assert!(PurlKey::same(a, b), "{a} vs {b}");
        }
        assert_eq!(
            PurlKey::new("pkg:nuget/Microsoft.Web.Infrastructure@1.0.0.0").as_str(),
            "pkg:nuget/microsoft.web.infrastructure@1.0.0"
        );
        // A non-zero revision is part of the identity.
        assert!(!PurlKey::same("pkg:nuget/A@1.0.0.1", "pkg:nuget/A@1.0.0"));
        assert!(!PurlKey::same("pkg:nuget/A@1.0.0-rc1", "pkg:nuget/A@1.0.0"));
        // The canonical spelling keeps the as-written version.
        assert_eq!(
            canonical_base_purl("pkg:nuget/A@1.0.0.0"),
            "pkg:nuget/a@1.0.0.0"
        );
        // An id or version that is missing keys as its canonical spelling.
        assert_eq!(PurlKey::new("pkg:nuget/A").as_str(), "pkg:nuget/a");
        assert_eq!(PurlKey::new("pkg:nuget/A@").as_str(), "pkg:nuget/a@");
        // The qualified key still tells release variants apart.
        assert_eq!(
            PurlKey::qualified("pkg:nuget/A@1.0.0.0?x=1").as_str(),
            "pkg:nuget/a@1.0.0?x=1"
        );
    }

    /// One identity rule: two NuGet purls share a [`PurlKey`] exactly when
    /// the vendored backend's version match (`normalize_nuget_version`, as
    /// `locked_at` and upstream restore compare) and NuGet's
    /// case-insensitive id match both say they are the same release.
    #[test]
    fn nuget_key_agrees_with_the_vendored_version_match() {
        let ids = ["Newtonsoft.Json", "newtonsoft.json", "Other"];
        let versions = [
            "13.0.3",
            "13.0.3.0",
            "13.00.3",
            "13.0.3.1",
            "13.0",
            "13.0.0",
            "13.0.3-Beta",
            "13.0.3-beta",
            "13.0.3+meta",
            "13.0.4",
        ];
        for (ia, va) in ids
            .iter()
            .flat_map(|i| versions.iter().map(move |v| (i, v)))
        {
            for (ib, vb) in ids
                .iter()
                .flat_map(|i| versions.iter().map(move |v| (i, v)))
            {
                let vendored = ia.eq_ignore_ascii_case(ib)
                    && normalize_nuget_version(va) == normalize_nuget_version(vb);
                assert_eq!(
                    PurlKey::same(
                        &format!("pkg:nuget/{ia}@{va}"),
                        &format!("pkg:nuget/{ib}@{vb}")
                    ),
                    vendored,
                    "{ia}@{va} vs {ib}@{vb}"
                );
            }
        }
    }

    /// B20 / #553: the NuGet global-cache crawl spells the purl lowercase,
    /// the API mixed-case; B73: a PEP 503 or NuGet case variant names the
    /// same release.
    #[test]
    fn nuget_case_and_pep503_spellings_share_a_key() {
        assert!(PurlKey::same(
            "pkg:nuget/Newtonsoft.Json@13.0.3",
            "pkg:nuget/newtonsoft.json@13.0.3"
        ));
        assert!(PurlKey::same(
            "pkg:pypi/typing_extensions@4.12.2",
            "pkg:pypi/typing-extensions@4.12.2"
        ));
        assert!(PurlKey::same(
            "pkg:pypi/Typing.Extensions@4.12.2",
            "pkg:pypi/typing-extensions@4.12.2"
        ));
        assert!(!PurlKey::same(
            "pkg:nuget/Newtonsoft.Json@13.0.3",
            "pkg:nuget/Newtonsoft.Json@13.0.4"
        ));
        // Case-sensitive ecosystems are not folded.
        assert!(!PurlKey::same(
            "pkg:maven/Org.Foo/bar@1.0",
            "pkg:maven/org.foo/bar@1.0"
        ));
        assert!(!PurlKey::same(
            "pkg:golang/github.com/Foo/bar@v1.0.0",
            "pkg:golang/github.com/foo/bar@v1.0.0"
        ));
    }

    #[test]
    fn qualified_keys_keep_variants_apart() {
        assert_eq!(
            PurlKey::qualified("pkg:pypi/Foo_Bar@1.0?artifact_id=abc"),
            PurlKey::qualified("pkg:pypi/foo-bar@1.0?artifact_id=abc")
        );
        assert_ne!(
            PurlKey::qualified("pkg:pypi/foo@1.0?artifact_id=abc"),
            PurlKey::qualified("pkg:pypi/foo@1.0?artifact_id=def")
        );
        assert_eq!(
            PurlKey::new("pkg:pypi/foo@1.0?artifact_id=abc"),
            PurlKey::new("pkg:pypi/foo@1.0?artifact_id=def")
        );
        assert_eq!(
            PurlKey::qualified("pkg:npm/%40s/x@1#sub").as_str(),
            "pkg:npm/@s/x@1#sub"
        );
        assert_eq!(PurlKey::qualified("pkg:npm/x@1").as_str(), "pkg:npm/x@1");
    }

    /// Every spelling variant of one release maps to one key, and changing
    /// the release (another name or version) never does: the property every
    /// former equality relation (ledger keys, prune, update detection,
    /// redirect matching, VEX, rollout, policy, remove/rollback identifiers)
    /// now inherits from this one type.
    #[test]
    fn every_spelling_variant_shares_one_key_and_no_other_release_does() {
        // (release, spellings of that same release)
        let cases: &[(&str, &[&str])] = &[
            (
                "pkg:npm/@scope/pkg@1.0.0",
                &[
                    "pkg:npm/%40scope/pkg@1.0.0",
                    "pkg:NPM/@scope/pkg@1.0.0",
                    "pkg:npm/@scope/pkg@1.0.0?artifact_id=x",
                    "pkg:npm/%40scope/pkg@1.0.0#lib",
                    " pkg:npm/@scope/pkg@1.0.0 ",
                ],
            ),
            (
                "pkg:pypi/typing-extensions@4.12.2",
                &[
                    "pkg:pypi/typing_extensions@4.12.2",
                    "pkg:pypi/Typing.Extensions@4.12.2",
                    "pkg:pypi/typing__extensions@4.12.2?artifact_id=whl",
                    "pkg:PyPI/TYPING-EXTENSIONS@4.12.2",
                ],
            ),
            (
                "pkg:nuget/Newtonsoft.Json@13.0.3",
                &[
                    "pkg:nuget/newtonsoft.json@13.0.3",
                    "pkg:nuget/NEWTONSOFT.JSON@13.0.3",
                    "pkg:nuget/Newtonsoft.Json@13.0.3?repository_url=x",
                ],
            ),
            (
                "pkg:composer/psr/log@3.0.2",
                &[
                    "pkg:composer/psr/log@v3.0.2",
                    "pkg:composer/PSR/Log@3.0.2.0",
                    "pkg:composer/psr%2Flog@3.0.2",
                ],
            ),
            (
                "pkg:golang/github.com/foo/bar@v1.0.0+incompatible",
                &["pkg:golang/github.com/foo/bar@v1.0.0%2Bincompatible"],
            ),
            (
                "pkg:gem/nokogiri@1.16.5",
                &["pkg:gem/nokogiri@1.16.5?platform=java"],
            ),
        ];
        for (release, spellings) in cases {
            let key = PurlKey::new(release);
            for spelling in *spellings {
                assert_eq!(PurlKey::new(spelling), key, "{spelling} vs {release}");
            }
            for (other, _) in cases.iter().filter(|(other, _)| other != release) {
                assert_ne!(PurlKey::new(other), key, "{other} vs {release}");
            }
            let (name, version) = release.rsplit_once('@').unwrap();
            for bumped in [format!("{name}@{version}9"), format!("{name}x@{version}")] {
                assert_ne!(PurlKey::new(&bumped), key, "{bumped}");
            }
        }
    }

    /// The composer half of [`PurlKey`] is exactly composer release
    /// equivalence, over the whole shared vector file (pairs of accepted
    /// AND rejected spellings).
    #[test]
    fn composer_key_equality_is_release_equivalence_over_every_vector_pair() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/composer-version-vectors.json"
        ))
        .unwrap();
        let mut inputs: Vec<&str> = v["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| case["input"].as_str().unwrap())
            .collect();
        for case in v["equivalence"].as_array().unwrap() {
            inputs.push(case["left"].as_str().unwrap());
            inputs.push(case["right"].as_str().unwrap());
        }
        inputs.retain(|version| {
            !version.is_empty()
                && version.trim() == *version
                && !version.contains(['?', '#', '%', '@', '/'])
        });
        let mut failures = Vec::new();
        for a in &inputs {
            for b in &inputs {
                let keyed = PurlKey::same(
                    &format!("pkg:composer/psr/log@{a}"),
                    &format!("pkg:composer/psr/log@{b}"),
                );
                if keyed != composer_versions_equivalent(a, b) {
                    failures.push(format!("{a:?} vs {b:?}: keyed {keyed}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
