//! Which package a yarn lock entry's own copy really installs, whatever
//! dependency name the entry is keyed by (#939, #1236).
//!
//! Yarn (classic and berry alike) keys a `file:` tarball or directory, a
//! url tarball and a berry `portal:` / `link:` / `exec:` / git dependency
//! by the name the depender gave it: `"lp2": "file:./left-pad-1.3.0.tgz"` locks as
//! `lp2@file:…`, while `node_modules/lp2` IS left-pad@1.3.0. No pin of
//! `left-pad` reaches that copy, so every reader that asks "does this lock
//! also install an unpatched copy of the patched `name@version`?" (lockfile
//! discovery, the vendored backends) reads the copy itself, through
//! [`CopyRef`], and so cannot disagree on which package it is.

use super::patterns::split_classic_pattern;
use super::source::{classic_copy_source, is_tarball_path, registry_tarball_name, CopySource};

/// Where a yarn lock entry's copy comes from, read for the package it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CopyRef {
    /// A root-relative `file:` tarball: the package is the `package.json`
    /// inside it.
    Tarball(String),
    /// A root-relative `file:` directory yarn copies into `node_modules`:
    /// the package is its `package.json` `name`, at the lock's version.
    Directory(String),
    /// A root-relative berry `portal:` / `link:` directory yarn links into
    /// `node_modules`: the lock records the placeholder version
    /// `0.0.0-use.local`, so the package's name AND version are its
    /// `package.json`'s.
    Linked(String, LinkKind),
    /// A url tarball (`#` fragment dropped): the package is the registry
    /// package its `/<name>/-/<leaf>-<version>.tgz` path names.
    Url(String),
    /// A root-relative berry `exec:` script that builds the package at
    /// install time: the lock names only its version, so the package is
    /// never known (#1630).
    Exec(String),
    /// A berry git remote that isn't http(s) (`git+ssh:`, `ssh:`, `git:`;
    /// `#` fragment dropped): the lock names only its version, so the
    /// package is never known (#1630). An http(s) git remote is a
    /// [`CopyRef::Url`], whose path names no registry package either.
    Git(String),
}

/// Which berry protocol a [`CopyRef::Linked`] copy came from. yarn installs
/// a `link:` to any directory, a package or plain assets, but refuses a
/// `portal:` whose target has no `package.json` (#1579).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkKind {
    Portal,
    Link,
}

impl CopyRef {
    /// The root-relative file to read for [`CopyRef::identity`]: the tarball
    /// itself, or the directory's `package.json`. `None` for a url, which
    /// names its package in its path, and for an `exec:` script or a git
    /// remote, which hold no package until yarn builds or clones them.
    ///
    /// `None` too for an absolute path: a lock is untrusted input, and an
    /// absolute spelling can name any file on the machine, or (a Windows
    /// UNC path) a network share. Such a copy is never read, so its package
    /// stays unknown (#1516).
    pub(crate) fn read_path(&self) -> Option<String> {
        if let CopyRef::Tarball(rel) | CopyRef::Directory(rel) | CopyRef::Linked(rel, _) = self {
            if crate::utils::relpath::is_anchored(rel) {
                return None;
            }
        }
        match self {
            CopyRef::Tarball(rel) => Some(rel.clone()),
            CopyRef::Directory(dir) | CopyRef::Linked(dir, _) => Some(if dir.is_empty() {
                "package.json".to_string()
            } else {
                format!("{dir}/package.json")
            }),
            CopyRef::Url(_) | CopyRef::Exec(_) | CopyRef::Git(_) => None,
        }
    }

    /// The `(name, version)` this copy installs, given the lock entry's
    /// `version` and the bytes read at [`CopyRef::read_path`]. `None` when
    /// the copy does not say (an unreadable or nameless manifest, a
    /// non-registry url, an `exec:` script, a git remote).
    pub(crate) fn identity(
        &self,
        lock_version: &str,
        bytes: Option<&[u8]>,
    ) -> Option<(String, String)> {
        let name = match self {
            CopyRef::Tarball(_) => tarball_manifest_name(bytes?)?,
            CopyRef::Directory(_) => manifest_name(bytes?)?,
            CopyRef::Linked(..) => {
                let manifest = parse_manifest(bytes?)?;
                return Some((package_name(&manifest)?, package_version(&manifest)?));
            }
            CopyRef::Url(url) => registry_tarball_name(url, lock_version)?,
            CopyRef::Exec(_) | CopyRef::Git(_) => return None,
        };
        Some((name, lock_version.to_string()))
    }

    /// The package a [`CopyRef::Linked`] copy's manifest names when it
    /// names no version, so [`CopyRef::identity`] can't say: the copy may
    /// be any version of that package, and of no other (#1579). `None` for
    /// any other copy, or a manifest that names no package (an empty or
    /// invalid npm name names none, so the copy may be any package).
    pub(crate) fn linked_name(&self, bytes: Option<&[u8]>) -> Option<String> {
        match self {
            CopyRef::Linked(..) => manifest_name(bytes?),
            _ => None,
        }
    }

    /// Where the copy installs from, for a warning or diagnostic: "installs
    /// it from …" / "links it to …". A url is redacted, since the phrase
    /// may be published (a VEX document, a JSON envelope).
    pub(crate) fn how(&self) -> String {
        match self {
            CopyRef::Tarball(rel) | CopyRef::Directory(rel) => {
                format!("installs it from the user's file:{rel}")
            }
            CopyRef::Linked(rel, _) => {
                let rel = if rel.is_empty() { "." } else { rel };
                format!("links it to the user's directory {rel} (portal:/link:)")
            }
            CopyRef::Url(url) => format!(
                "installs it from {:?}",
                crate::utils::redact::redact_url(url)
            ),
            CopyRef::Exec(rel) => format!("builds it with the user's exec: script {rel}"),
            CopyRef::Git(url) => format!(
                "installs it from git {:?}",
                crate::utils::redact::redact_url(url)
            ),
        }
    }
}

/// The copy a classic block installs from its key patterns and `resolved`:
/// a `file:` path in a key pattern (relative to the root, where yarn 1
/// writes it, and read there even when it leaves the root: yarn installs
/// `file:../shared/left-pad` all the same, #1516), else an http(s)
/// `resolved`. `None` for anything else. The caller decides which blocks
/// are copies at all ([`super::source::classic_copy_source`]).
pub(crate) fn classic_copy_ref(patterns: &[String], resolved: Option<&str>) -> Option<CopyRef> {
    let file = patterns.iter().find_map(|p| {
        let (_, range) = split_classic_pattern(p)?;
        range.strip_prefix("file:")
    });
    match file {
        Some(path) => {
            let path = path.split('#').next().unwrap_or_default();
            let rel = copy_path("", path)?;
            Some(if is_tarball_path(path) {
                CopyRef::Tarball(rel)
            } else {
                CopyRef::Directory(rel)
            })
        }
        None => {
            let url = resolved?.split('#').next().unwrap_or_default();
            url.starts_with("http")
                .then(|| CopyRef::Url(url.to_string()))
        }
    }
}

/// The package a classic `file:` directory or url copy really installs,
/// whatever dependency name its key carries (#1236), with where yarn 1
/// installs it from: read through [`classic_copy_ref`] and
/// [`CopyRef::identity`], the reader vendored and VEX use, so the hosted
/// rewriter makes the same decision for every copy (#1951). `read_text`
/// gets [`CopyRef::read_path`] (root-relative, possibly climbing above the
/// root; never absolute). `None` for any other block, a `file:` tarball
/// (whose bytes a text reader can't open), a url naming no registry
/// package, or an unreadable or nameless manifest.
pub(crate) fn classic_copy_name(
    patterns: &[String],
    resolved: Option<&str>,
    version: &str,
    read_text: impl Fn(&str) -> Option<String>,
) -> Option<(String, CopySource)> {
    let source = classic_copy_source(patterns, resolved);
    let copy = classic_copy_ref(patterns, resolved)?;
    match (source, &copy) {
        (CopySource::Directory, CopyRef::Directory(_))
        | (CopySource::RemoteTarball, CopyRef::Url(_)) => {}
        _ => return None,
    }
    let text = match copy.read_path() {
        Some(rel) => Some(read_text(&rel)?),
        None => None,
    };
    let (name, _) = copy.identity(version, text.as_deref().map(str::as_bytes))?;
    Some((name, source))
}

/// The copy a berry locator `reference` installs from: a `file:` tarball or
/// directory, a `portal:` / `link:` directory, an `exec:` script (each
/// relative to the workspace its `locator=` binding names), an http(s)
/// url, or another git remote. `None` for any other protocol (`npm:`,
/// `workspace:`, `patch:`). A path that leaves the root is still read
/// there ([`copy_path`]).
pub(crate) fn berry_copy_ref(reference: &str) -> Option<CopyRef> {
    let url = || reference.split('#').next().unwrap_or_default().to_string();
    if reference.starts_with("http") {
        return Some(CopyRef::Url(url()));
    }
    // yarn's git resolver takes these besides http(s) (#1630); `git@host:`
    // is the scp-like ssh spelling.
    if ["git:", "git+", "ssh:", "git@"]
        .iter()
        .any(|p| reference.starts_with(p))
    {
        return Some(CopyRef::Git(url()));
    }
    // `None` for `file:`, which is a tarball or a directory by its path.
    type Kind = Option<fn(String) -> CopyRef>;
    let (path, kind): (_, Kind) = if let Some(path) = reference.strip_prefix("file:") {
        (path, None)
    } else if let Some(path) = reference.strip_prefix("portal:") {
        (path, Some(|rel| CopyRef::Linked(rel, LinkKind::Portal)))
    } else if let Some(path) = reference.strip_prefix("link:") {
        (path, Some(|rel| CopyRef::Linked(rel, LinkKind::Link)))
    } else if let Some(path) = reference.strip_prefix("exec:") {
        (path, Some(CopyRef::Exec))
    } else {
        return None;
    };
    // Cut the `::locator=…` bindings and any `#` selector; a single `:` is
    // part of the path (a Windows drive, `portal:C:/Users/me/lp`).
    let path = path.split("::").next().unwrap_or_default();
    let path = path.split('#').next().unwrap_or_default();
    let rel = berry_copy_path(reference, path)?;
    Some(if let Some(kind) = kind {
        kind(rel)
    } else if is_tarball_path(path) {
        CopyRef::Tarball(rel)
    } else {
        CopyRef::Directory(rel)
    })
}

/// The root-relative path a berry `file:` / `portal:` / `link:` / `exec:`
/// reference names: relative to the workspace in its `locator=` binding
/// (`b@workspace:packages/b`), or to the root when it has none
/// ([`copy_path`]).
fn berry_copy_path(reference: &str, path: &str) -> Option<String> {
    let workspace = reference
        .split_once("::")
        .and_then(|(_, bindings)| bindings.split('&').find_map(|b| b.strip_prefix("locator=")))
        .map(crate::utils::purl::percent_decode_purl_component)
        .and_then(|locator| {
            locator
                .split_once("@workspace:")
                .map(|(_, ws)| ws.to_string())
        })
        .unwrap_or_default();
    let workspace = if workspace == "." {
        String::new()
    } else {
        workspace
    };
    copy_path(&workspace, path)
}

/// Where a copy's `path`, relative to the root-relative directory `base`,
/// is read from: normalized and root-relative, keeping one leading `../`
/// per level it climbs above the root (`../shared/left-pad`), or as
/// spelled when it is absolute. yarn installs a copy from outside the
/// project as readily as one inside it, so dropping such a path would
/// leave the copy unread and its package unattributed (#1516). `None`
/// only for an empty path.
fn copy_path(base: &str, path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    if crate::utils::relpath::is_anchored(path) {
        return Some(path.to_string());
    }
    let joined = if base.is_empty() {
        path.to_string()
    } else {
        format!("{base}/{path}")
    };
    Some(crate::utils::relpath::normalize_rel_keeping_escapes(
        &joined,
    ))
}

fn parse_manifest(bytes: &[u8]) -> Option<serde_json::Value> {
    let bytes = crate::formats::text::strip_bom_bytes(bytes);
    serde_json::from_slice::<serde_json::Value>(bytes).ok()
}

/// `name` of a `package.json`, when it names a package ([`package_name`]).
pub(crate) fn manifest_name(bytes: &[u8]) -> Option<String> {
    package_name(&parse_manifest(bytes)?)
}

/// A parsed manifest's `name`, when it names a package at all. An empty
/// name, or one npm could never have published (a path such as `../x`,
/// whitespace, any character outside npm's url-safe set), names none, so a
/// copy holding it may be any package (#1579, #1598): reading it literally
/// would call the copy "some other package" and let it escape every
/// contest.
fn package_name(manifest: &serde_json::Value) -> Option<String> {
    let name = manifest.get("name")?.as_str()?;
    crate::vendor::vlt_lock_text::is_registry_package_name(name).then(|| name.to_string())
}

/// A parsed manifest's `version`, when it names one: npm's semver grammar,
/// with build metadata dropped as npm drops it (`1.3.0+build.5` IS 1.3.0).
/// An empty or non-semver version (`""`, `v1.3.0`, `latest`) names none,
/// as a missing one does (#1579, #1598).
fn package_version(manifest: &serde_json::Value) -> Option<String> {
    let version = manifest.get("version")?.as_str()?;
    crate::vendor::vlt_lock_text::is_npm_semver(version)
        .then(|| version.split('+').next().unwrap_or(version).to_string())
}

/// `name` of the `package.json` inside an npm tarball.
fn tarball_manifest_name(bytes: &[u8]) -> Option<String> {
    let manifest =
        crate::patch::package::read_archive_member_any_root(bytes, "package.json").ok()??;
    manifest_name(&manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pats(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn classic_refs_split_tarballs_directories_and_urls() {
        assert_eq!(
            classic_copy_ref(
                &pats(&["lp2@file:./forks/lp.tgz"]),
                Some("file:./forks/lp.tgz")
            ),
            Some(CopyRef::Tarball("forks/lp.tgz".into()))
        );
        assert_eq!(
            classic_copy_ref(&pats(&["lp2@file:./lpdir"]), None),
            Some(CopyRef::Directory("lpdir".into()))
        );
        assert_eq!(
            classic_copy_ref(
                &pats(&["lp2@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"]),
                Some("https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz#abc"),
            ),
            Some(CopyRef::Url(
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz".into()
            ))
        );
        // #1516: yarn installs a copy from outside the root all the same,
        // so it is read there, not dropped.
        assert_eq!(
            classic_copy_ref(&pats(&["lp2@file:../ext/lpdir"]), None),
            Some(CopyRef::Directory("../ext/lpdir".into()))
        );
        assert_eq!(
            classic_copy_ref(
                &pats(&["lp2@file:../shared/lp.tgz"]),
                Some("file:../shared/lp.tgz#abc")
            ),
            Some(CopyRef::Tarball("../shared/lp.tgz".into()))
        );
        let abs = classic_copy_ref(&pats(&["lp2@file:/abs/lpdir"]), None);
        assert_eq!(abs, Some(CopyRef::Directory("/abs/lpdir".into())));
        assert_eq!(
            abs.unwrap().read_path(),
            None,
            "an absolute path is never read"
        );
    }

    /// #1516: yarn strips a `file:` tarball's first path segment whatever
    /// its name, so a `git archive --prefix=left-pad-1.3.0/` tarball names
    /// its package like a `package/` one.
    #[test]
    fn tarball_identity_reads_any_root_directory() {
        let tarball = CopyRef::Tarball("lp.tgz".into());
        for root in ["package", "left-pad-1.3.0"] {
            let bytes = crate::vex::discover::testing::npm_tgz_rooted(root, "left-pad", "1.3.0");
            assert_eq!(
                tarball.identity("1.3.0", Some(&bytes)),
                Some(("left-pad".into(), "1.3.0".into())),
                "{root}/"
            );
        }
    }

    #[test]
    fn berry_refs_resolve_against_the_locator_workspace() {
        let ws = "::locator=b%40workspace%3Apackages%2Fb";
        assert_eq!(
            berry_copy_ref(&format!("file:../../forks/lp.tgz#../../forks/lp.tgz{ws}")),
            Some(CopyRef::Tarball("forks/lp.tgz".into()))
        );
        assert_eq!(
            berry_copy_ref(&format!("file:../../../lp.tgz#../../../lp.tgz{ws}")),
            Some(CopyRef::Tarball("../lp.tgz".into())),
            "three levels up from packages/b leaves the root, and is read there (#1516)"
        );
        assert_eq!(
            berry_copy_ref(&format!("file:../forks/lp.tgz#../forks/lp.tgz{ws}")),
            Some(CopyRef::Tarball("packages/forks/lp.tgz".into()))
        );
        assert_eq!(
            berry_copy_ref(&format!("file:../forks/lp#../forks/lp{ws}")),
            Some(CopyRef::Directory("packages/forks/lp".into()))
        );
        assert_eq!(
            berry_copy_ref(&format!("portal:../lp{ws}")),
            Some(CopyRef::Linked("packages/lp".into(), LinkKind::Portal))
        );
        assert_eq!(
            berry_copy_ref("link:./vend/lp::locator=app%40workspace%3A."),
            Some(CopyRef::Linked("vend/lp".into(), LinkKind::Link))
        );
        assert_eq!(berry_copy_ref("npm:1.3.0"), None);
        assert_eq!(berry_copy_ref("workspace:packages/b"), None);
    }

    /// #1630: an `exec:` generator, or a git remote that isn't http(s),
    /// installs a copy under the dependency name whose package the lock
    /// doesn't say. It is a copy all the same, never read, so it may be
    /// any package at its lock version.
    #[test]
    fn issue_1630_exec_and_git_refs_are_unread_copies() {
        let ws = "::locator=b%40workspace%3Apackages%2Fb";
        let exec = berry_copy_ref(&format!("exec:./gen.js#./gen.js::hash=db115a&{}", &ws[2..]));
        assert_eq!(exec, Some(CopyRef::Exec("packages/b/gen.js".into())));
        for git in [
            "git+ssh://git@github.com/stevemao/left-pad.git#commit=5d3c4f2",
            "ssh://git@github.com/stevemao/left-pad.git#commit=5d3c4f2",
            "git://github.com/stevemao/left-pad.git#commit=5d3c4f2",
            "git@github.com:stevemao/left-pad.git#commit=5d3c4f2",
        ] {
            let source = berry_copy_ref(git);
            assert_eq!(
                source,
                Some(CopyRef::Git(git.split('#').next().unwrap().into())),
                "{git}"
            );
        }
        for source in [exec.unwrap(), CopyRef::Git("ssh://git@h/x.git".into())] {
            assert_eq!(source.read_path(), None, "{source:?}");
            assert_eq!(source.identity("1.3.0", None), None, "{source:?}");
            assert_eq!(source.linked_name(None), None, "{source:?}");
        }
        assert_eq!(
            CopyRef::Git("git+ssh://tok:secret@h/x.git".into()).how(),
            "installs it from git \"git+ssh://<redacted>@h/x.git\""
        );
        assert_eq!(
            CopyRef::Exec("gen.js".into()).how(),
            "builds it with the user's exec: script gen.js"
        );
    }

    /// #1540: an absolute `portal:` / `link:` path keeps its whole spelling,
    /// a Windows drive's `:` included, and is never read.
    #[test]
    fn absolute_linked_refs_keep_the_path_and_are_unread() {
        let ws = "::locator=app%40workspace%3A.";
        for (reference, path, kind) in [
            (
                format!("portal:/home/me/lp{ws}"),
                "/home/me/lp",
                LinkKind::Portal,
            ),
            (
                format!("link:/home/me/lp{ws}"),
                "/home/me/lp",
                LinkKind::Link,
            ),
            (
                format!("portal:C:/Users/me/lp{ws}"),
                "C:/Users/me/lp",
                LinkKind::Portal,
            ),
        ] {
            assert_eq!(
                berry_copy_ref(&reference),
                Some(CopyRef::Linked(path.into(), kind)),
                "{reference}"
            );
        }
        assert!(CopyRef::Linked("/home/me/lp".into(), LinkKind::Portal)
            .read_path()
            .is_none());
        assert_eq!(
            CopyRef::Linked("vend/lp".into(), LinkKind::Link)
                .read_path()
                .as_deref(),
            Some("vend/lp/package.json")
        );
    }

    #[test]
    fn linked_identity_reads_name_and_version_from_the_manifest() {
        let linked = CopyRef::Linked("vend/lp".into(), LinkKind::Portal);
        assert_eq!(linked.read_path().as_deref(), Some("vend/lp/package.json"));
        let manifest = br#"{"name":"left-pad","version":"1.3.0"}"#;
        assert_eq!(
            linked.identity("0.0.0-use.local", Some(manifest)),
            Some(("left-pad".into(), "1.3.0".into()))
        );
        assert_eq!(
            linked.identity("0.0.0-use.local", Some(br#"{"name":"x"}"#)),
            None
        );
        let dir = CopyRef::Directory("lpdir".into());
        assert_eq!(
            dir.identity("1.3.0", Some(br#"{"name":"left-pad","version":"9.9.9"}"#)),
            Some(("left-pad".into(), "1.3.0".into()))
        );
        assert_eq!(dir.identity("1.3.0", None), None);
    }

    /// #1598: an empty or invalid npm name names no package, and an empty
    /// or non-semver version names no version, as a missing key does
    /// (#1579), for every copy whose manifest is read.
    #[test]
    fn invalid_manifest_name_or_version_identifies_nothing() {
        let linked = CopyRef::Linked("vend/lp".into(), LinkKind::Portal);
        let dir = CopyRef::Directory("lpdir".into());
        let tarball = CopyRef::Tarball("lp.tgz".into());
        for name in [
            "",
            "../x",
            " left-pad",
            "left-pad ",
            "left pad",
            "a/b/c",
            "left-pad\u{200b}",
            "left-pad?",
            "@/left-pad",
            ".left-pad",
        ] {
            let manifest = serde_json::json!({ "name": name, "version": "1.3.0" }).to_string();
            assert_eq!(
                linked.identity("0.0.0-use.local", Some(manifest.as_bytes())),
                None,
                "linked {name:?}"
            );
            assert_eq!(linked.linked_name(Some(manifest.as_bytes())), None);
            assert_eq!(
                dir.identity("1.3.0", Some(manifest.as_bytes())),
                None,
                "directory {name:?}"
            );
            let bytes = crate::vex::discover::testing::npm_tgz_rooted("package", name, "1.3.0");
            assert_eq!(
                tarball.identity("1.3.0", Some(&bytes)),
                None,
                "tarball {name:?}"
            );
        }
        for version in [
            "",
            " 1.3.0",
            "v1.3.0",
            "latest",
            "1.3",
            "9007199254740993.0.0",
        ] {
            let manifest =
                serde_json::json!({ "name": "left-pad", "version": version }).to_string();
            assert_eq!(
                linked.identity("0.0.0-use.local", Some(manifest.as_bytes())),
                None,
                "linked version {version:?}"
            );
            assert_eq!(
                linked.linked_name(Some(manifest.as_bytes())).as_deref(),
                Some("left-pad"),
                "a usable name still says which package (#1579)"
            );
        }
        // Valid spellings keep their identity.
        for (name, version) in [
            ("left-pad", "1.3.0"),
            ("@scope/left-pad", "1.3.0-beta.1"),
            ("Left_Pad.js", "1.3.0"),
        ] {
            let manifest = serde_json::json!({ "name": name, "version": version }).to_string();
            assert_eq!(
                linked.identity("0.0.0-use.local", Some(manifest.as_bytes())),
                Some((name.into(), version.into()))
            );
        }
        // Build metadata is no part of npm's version: the copy IS 1.3.0.
        assert_eq!(
            linked.identity(
                "0.0.0-use.local",
                Some(br#"{"name":"left-pad","version":"1.3.0+build.5"}"#)
            ),
            Some(("left-pad".into(), "1.3.0".into()))
        );
    }

    /// #1579: a linked manifest naming a package but no version names that
    /// package; an empty or invalid name names none.
    #[test]
    fn linked_name_reads_a_valid_name_only() {
        let linked = CopyRef::Linked("vend/lp".into(), LinkKind::Portal);
        assert_eq!(
            linked
                .linked_name(Some(br#"{"name":"left-pad"}"#))
                .as_deref(),
            Some("left-pad")
        );
        for manifest in [&br#"{"name":""}"#[..], br#"{"name":"../x"}"#, br#"{}"#] {
            assert_eq!(linked.linked_name(Some(manifest)), None);
        }
        assert_eq!(
            CopyRef::Directory("lp".into()).linked_name(Some(br#"{"name":"left-pad"}"#)),
            None
        );
    }
}
