//! Vendored-path layout: builders, the lockfile-string recovery parser, and
//! the leaf↔PURL round-trip used by the orphan sweep.
//!
//! ## The convention (contract-documented)
//!
//! ```text
//! .socket/vendor/<eco>/<patch-uuid>/<natural-leaf>
//! ```
//!
//! The full 36-char lowercase hyphenated patch UUID is a dedicated path level,
//! so the UUID appears verbatim in every lockfile-visible path string —
//! external tools recover "this dependency is Socket-vendored, by patch X"
//! from the lockfile alone, with no access to `.socket/manifest.json` or
//! `state.json`. Each ecosystem keeps its canonical artifact name as the leaf
//! (wheel filenames stay pip-parseable, tarballs stay npm-conventional).
//! Updating a patch changes the UUID, which changes the path, which changes
//! the lockfile — staleness is diffable by construction.
//!
//! ## Leaves per ecosystem
//!
//! | eco      | leaf                                   |
//! |----------|----------------------------------------|
//! | npm      | `[@scope/]<name>-<version>.tgz`; vlt: `[@scope/]<bare>-<version>/node_modules/<name>/` |
//! | cargo    | `[.pnpm/]<name>-<version>/`            |
//! | golang   | `<module>@<version>/` (nested dirs)    |
//! | composer | `<vendor>/<name>@<version>/`           |
//! | gem      | `<name>-<version>/`                    |
//! | pypi     | `<dist>-<version>-<tags>.whl` (PEP 427); server sdist: `<dist>-<version>.tar.gz` / `.tgz` / `.zip` |
//! | nuget    | `<idLower>.<versionNorm>.nupkg`; for a rules_csharp hub: `<idLower>/<versionNorm>/<idLower>.<versionNorm>.nupkg` |
//! | maven    | `<g-as-path>/<a>/<v>/<a>-<v>.jar`      |

use std::path::{Path, PathBuf};

use crate::crawlers::Ecosystem;
use crate::patch::path_safety::{is_canonical_uuid, is_safe_multi_segment, is_safe_single_segment};
use crate::utils::fs::list_dir_entries;

/// Project-relative root of all vendored artifacts.
pub(crate) const VENDOR_DIR: &str = ".socket/vendor";

/// The ecosystem directory names under [`VENDOR_DIR`]. These double as the
/// `<eco>` capture of the recovery convention.
pub(crate) const ECOSYSTEM_DIRS: &[&str] = &[
    "npm", "cargo", "golang", "composer", "gem", "pypi", "nuget", "maven",
];

/// The vendor ecosystem-dir name for a PURL, or `None` when the ecosystem has
/// no vendor backend (jsr).
///
/// The dir name is `Ecosystem::cli_name()`: both are persisted contracts
/// (cli_name in manifests/sidecars, the dir in committed vendor paths) and
/// they deliberately share one spelling — see `ECOSYSTEM_DIRS` above.
pub fn ecosystem_dir_for_purl(purl: &str) -> Option<&'static str> {
    match Ecosystem::from_purl(purl)? {
        Ecosystem::Deno => None,
        eco => Some(eco.cli_name()),
    }
}

/// The project-relative uuid dir (`.socket/vendor/<eco>/<uuid>`), validated.
///
/// SECURITY: `uuid` comes from a committed, tamper-able manifest/state file
/// and keys an on-disk directory that vendor creates and `--revert` deletes.
/// Anything that is not the exact canonical UUID grammar is rejected
/// fail-closed before any disk access.
pub fn vendor_uuid_dir_rel(eco: &str, uuid: &str) -> Option<String> {
    if !ECOSYSTEM_DIRS.contains(&eco) || !is_canonical_uuid(uuid) {
        return None;
    }
    Some(format!("{VENDOR_DIR}/{eco}/{uuid}"))
}

/// The outermost of `.socket`, `.socket/vendor`, `.socket/vendor/<eco>` and
/// `.socket/vendor/<eco>/<uuid>` under `project_root` that is a symlink (or
/// a Windows junction), project-relative and forward-slashed; `None` when
/// none is. The `<eco>` level is only checked for a known ecosystem dir
/// (`jvm` counts as `maven`, which also checks the JVM repository trees
/// `.socket/vendor/maven2` and `.socket/vendor/gradle`) and the `<uuid>`
/// level only for a canonical uuid.
///
/// Vendor staging creates these dirs itself and never writes symlinks, so a
/// linked level is never ours: its target may be another project's vendor
/// store (two projects sharing one `.socket/vendor/npm`, #664) or another
/// project's whole `.socket` (#887). Writing a unit through it, or deleting
/// one, reaches that other project. Every vendor and revert dispatch
/// refuses on this before touching anything, as [`sweep_vendor_dirs`]
/// already skips a linked eco or uuid dir. The check itself is
/// [`containment::linked_level`](crate::utils::containment::linked_level).
pub fn vendor_dir_symlink(project_root: &Path, eco: &str, uuid: Option<&str>) -> Option<String> {
    // A `jvm` ledger entry is reverted by the maven backend, and every
    // maven-family entry may own files in the JVM repository trees
    // (`.socket/vendor/maven2`, `.socket/vendor/gradle`) as well as a
    // `maven/<uuid>` unit.
    let eco = super::jvm::layout::ledger_ecosystem(eco);
    let mut deepest = VENDOR_DIR.to_string();
    let mut trees: Vec<String> = Vec::new();
    if ECOSYSTEM_DIRS.contains(&eco) {
        deepest = uuid
            .and_then(|u| vendor_uuid_dir_rel(eco, u))
            .unwrap_or_else(|| format!("{VENDOR_DIR}/{eco}"));
        if eco == "maven" {
            trees.extend(
                super::jvm::layout::VENDOR_TREES
                    .iter()
                    .map(|t| t.to_string()),
            );
        }
    }
    std::iter::once(deepest).chain(trees).find_map(|rel| {
        let link = crate::utils::containment::linked_level(project_root, &project_root.join(rel))?;
        let rel = link.strip_prefix(project_root).ok()?;
        Some(rel.to_string_lossy().replace('\\', "/"))
    })
}

/// The user-facing reason for a [`vendor_dir_symlink`] hit at `link`.
pub fn vendor_dir_symlink_detail(link: &str) -> String {
    format!(
        "`{link}` is a symlink; socket-patch creates its vendor directories itself and \
         will not write or delete vendored artifacts through a link, whose target may \
         belong to another project. Replace the link with a real directory (copy the \
         artifacts this project needs into it) and re-run"
    )
}

/// One parsed vendored path (the output of [`parse_vendor_path`]).
#[derive(Debug)]
pub struct VendorPathParts {
    /// Ecosystem dir name (`npm`, `cargo`, …).
    pub eco: String,
    /// The 36-char canonical patch UUID.
    pub uuid: String,
    /// Everything after the uuid level, forward-slashed, no trailing slash.
    pub leaf: String,
}

/// Recover `(eco, uuid, leaf)` from a vendored path recorded in a file at
/// the project root — `file:` npm specs, `./`-prefixed go.mod replace
/// targets, composer dist urls, requirement lines, backslashed Windows
/// spellings. `None` means the string is not a path into THIS project's
/// `.socket/vendor/`.
///
/// This is the writers' ownership rule: every vendored writer, reverter
/// and GC claims a lock entry or wiring line only through it (or
/// [`parse_vendor_path_from`] for a file below the root). The anchor must
/// START the path, after `file:` and `./`: a `../.socket/vendor/…` or
/// `/abs/.socket/vendor/…` spelling names ANOTHER project's vendor store
/// (a sibling checkout's), and claiming it would let `vendor --revert` or
/// GC rewrite or delete wiring that project owns. To merely RECOGNIZE a
/// vendored path wherever it points (to report it, or to keep a directory
/// a lockfile may still name), use [`recognize_vendor_path_anywhere`].
pub fn parse_vendor_path(s: &str) -> Option<VendorPathParts> {
    parse_vendor_path_from("", s)
}

/// [`parse_vendor_path`] for a string recorded in a file whose directory
/// is `base` (project-root-relative, `/`-separated, `""` for the root): a
/// pnpm importer's `specifier: file:../../.socket/vendor/…`, a
/// requirements file in `deploy/` naming `../.socket/vendor/…`. Only `.`
/// and `..` segments may precede the anchor, and they must resolve from
/// `base` to exactly the project root — never above it, never into a
/// sub-project's own `.socket/vendor/`.
pub fn parse_vendor_path_from(base: &str, s: &str) -> Option<VendorPathParts> {
    parse_vendor_reference_from(base, s).filter(|parts| !parts.leaf.is_empty())
}

/// [`parse_vendor_path`], also accepting a machine-absolute spelling
/// (`/home/ci/app/.socket/vendor/npm/<uuid>/…`), for pnpm <= 8 locks ONLY:
/// pnpm itself records a `file:` override specifier as an absolute path,
/// so a committed lock carries the vendoring checkout's absolute root,
/// which is this project at another path. The writer still binds the
/// result to its own entry's uuid and leaf. A relative escape
/// (`../.socket/vendor/…`) is still never ours, nor is an absolute path
/// with `.`/`..` segments.
pub fn parse_vendor_path_or_machine_absolute(s: &str) -> Option<VendorPathParts> {
    parse_vendor_path(s).or_else(|| {
        let norm = normalize_vendor_spelling(s);
        let idx = vendor_anchor_index(&norm)?;
        let prefix = &norm[..idx];
        // A drive-absolute spelling (`C:/…`, backslashes already folded)
        // is absolute whichever OS reads the lock: one written on Windows
        // reverts on Linux CI too.
        let drive = prefix
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && prefix.get(1..3) == Some(":/");
        let absolute = (crate::utils::relpath::is_anchored(prefix) || drive)
            && !prefix.split('/').any(|seg| matches!(seg, "." | ".."));
        if !absolute {
            return None;
        }
        split_vendor_rest(&norm[idx + VENDOR_DIR.len() + 1..]).filter(|p| !p.leaf.is_empty())
    })
}

/// [`parse_vendor_path`] for a package locator or descriptor that prefixes
/// the path with its package name: yarn berry's
/// `resolution: "left-pad@file:./.socket/vendor/…"`, a pnpm v9
/// `left-pad@file:.socket/vendor/…` key. The `[@scope/]name@` is cut, and
/// the rest must be root-anchored as usual; a string without that prefix
/// is parsed as it stands.
pub fn parse_vendor_locator(s: &str) -> Option<VendorPathParts> {
    let s = s.trim();
    let name_end = if let Some(scoped) = s.strip_prefix('@') {
        scoped
            .find('/')
            .map(|slash| slash + 1)
            .and_then(|slash| s[slash + 1..].find(['@', '/']).map(|at| slash + 1 + at))
    } else {
        s.find(['@', '/'])
    };
    match name_end {
        Some(at) if at > 0 && s.as_bytes()[at] == b'@' => parse_vendor_path(&s[at + 1..]),
        _ => parse_vendor_path(s),
    }
}

/// [`parse_vendor_path`]'s grammar, also accepting a reference to the uuid
/// directory itself (`leaf` empty): NuGet's vendored feed
/// (`value=".socket/vendor/nuget/<uuid>"`) and Maven's vendored repository
/// (`<url>file://${project.basedir}/.socket/vendor/maven/<uuid></url>`,
/// whose caller strips the basedir prefix) name the unit, not a file
/// inside it.
pub fn parse_vendor_reference(s: &str) -> Option<VendorPathParts> {
    parse_vendor_reference_from("", s)
}

/// [`parse_vendor_reference`] for a file whose directory is `base` (see
/// [`parse_vendor_path_from`]).
pub fn parse_vendor_reference_from(base: &str, s: &str) -> Option<VendorPathParts> {
    split_vendor_rest(&vendor_rest_from(base, s)?)
}

/// Recover `(eco, uuid, leaf)` from a vendored path wherever its
/// `.socket/vendor/` anchor sits — `../.socket/vendor/…`, an absolute
/// path, another project's store. For RECOGNITION only (reporting a
/// reference, keeping a directory a lockfile may still name from being
/// swept): never the basis for rewriting, reverting or deleting wiring,
/// which [`parse_vendor_path`] gates. `leaf` may be empty (a uuid-dir
/// reference).
pub fn recognize_vendor_path_anywhere(s: &str) -> Option<VendorPathParts> {
    let norm = normalize_vendor_spelling(s);
    let idx = vendor_anchor_index(&norm)?;
    split_vendor_rest(&norm[idx + VENDOR_DIR.len() + 1..])
}

/// `s` with surrounding whitespace, `\/` JSON escapes, backslashes and a
/// leading `file:` normalized away.
fn normalize_vendor_spelling(s: &str) -> String {
    let norm = s.trim().replace("\\/", "/").replace('\\', "/");
    match norm.strip_prefix("file:") {
        Some(rest) => rest.to_string(),
        None => norm,
    }
}

/// The byte index of the first `.socket/vendor/` anchor in `norm` at a
/// path-component boundary.
fn vendor_anchor_index(norm: &str) -> Option<usize> {
    let anchor = format!("{VENDOR_DIR}/");
    let mut from = 0;
    while let Some(found) = norm[from..].find(&anchor) {
        let idx = from + found;
        if idx == 0 || norm.as_bytes()[idx - 1] == b'/' {
            return Some(idx);
        }
        from = idx + 1;
    }
    None
}

/// Everything after the `.socket/vendor/` anchor of a path recorded in a
/// file at `base` (see [`parse_vendor_path_from`]) when that anchor is THIS
/// project's vendor directory, else `None`. The one root-anchoring rule the
/// writers ([`parse_vendor_path`]) and VEX discovery
/// ([`crate::vex::discover::vendor_ref`]) share.
pub(crate) fn vendor_rest_from(base: &str, s: &str) -> Option<String> {
    let norm = normalize_vendor_spelling(s);
    let idx = vendor_anchor_index(&norm)?;
    let prefix = &norm[..idx];
    // Only `.`/`..` may lead to the anchor: a named segment can be a link
    // whose `..` the OS resolves elsewhere, and an anchored (absolute)
    // spelling names whatever store it names.
    if crate::utils::relpath::is_anchored(prefix)
        || prefix.split('/').any(|seg| !matches!(seg, "" | "." | ".."))
    {
        return None;
    }
    let landed = crate::utils::relpath::resolve_rel(base, prefix, 0)?;
    landed
        .is_empty()
        .then(|| norm[idx + VENDOR_DIR.len() + 1..].to_string())
}

/// `<eco>/<uuid>[/<leaf>]`, split and validated.
fn split_vendor_rest(rest: &str) -> Option<VendorPathParts> {
    let mut it = rest.splitn(3, '/');
    let eco = it.next()?;
    let uuid = it.next()?;
    let leaf = it.next().unwrap_or("").trim_end_matches('/');
    if !ECOSYSTEM_DIRS.contains(&eco) || !is_canonical_uuid(uuid) {
        return None;
    }
    Some(VendorPathParts {
        eco: eco.to_string(),
        uuid: uuid.to_string(),
        leaf: leaf.to_string(),
    })
}

/// Do two wiring-record keys name the same lockfile fragment across a patch
/// update? Byte-equal keys always match. Keys that embed a
/// `.socket/vendor/<eco>/<uuid>/` path (yarn berry's `file:` locator lock
/// key) additionally match when they are equal with every uuid level
/// normalized away — updating a patch changes the uuid, which changes the
/// embedded path, but the record still names the same lock entry. The
/// re-vendor carry-forward relies on this to keep the pre-vendor `original`
/// across patch updates; keys without a recognizable vendored path only ever
/// match byte-equal.
pub fn wiring_key_matches(a: &str, b: &str) -> bool {
    a == b || wiring_key(a) == wiring_key(b)
}

/// Keep a literal `*` path distinct from a normalized UUID path.
#[derive(PartialEq, Eq, Hash)]
pub(super) enum WiringKey<'a> {
    Literal(&'a str),
    Vendored(String),
}

/// Replace each UUID in a recognized vendored path with `*`. Borrow
/// ordinary lock keys unchanged.
pub(super) fn wiring_key(s: &str) -> WiringKey<'_> {
    if !s.contains(VENDOR_DIR) {
        return WiringKey::Literal(s);
    }
    let anchor = format!("{VENDOR_DIR}/");
    let mut out = String::new();
    let mut rest = s;
    let mut replaced = false;
    while let Some(idx) = rest.find(&anchor) {
        let head_end = idx + anchor.len();
        out.push_str(&rest[..head_end]);
        rest = &rest[head_end..];
        let Some((eco, tail)) = rest.split_once('/') else {
            break;
        };
        if !ECOSYSTEM_DIRS.contains(&eco) {
            continue;
        }
        let uuid_end = tail.find('/').unwrap_or(tail.len());
        if !is_canonical_uuid(&tail[..uuid_end]) {
            continue;
        }
        out.push_str(eco);
        out.push_str("/*");
        rest = &tail[uuid_end..];
        replaced = true;
    }
    if !replaced {
        return WiringKey::Literal(s);
    }
    out.push_str(rest);
    WiringKey::Vendored(out)
}

/// Split a `<name>-<version>` leaf at the version boundary: the version is
/// the suffix after the LAST `-` that is immediately followed by a digit
/// (versions always start with a digit; names may contain digit-bearing
/// segments like `base-64`). Returns `(name, version)`.
fn split_name_version(leaf: &str) -> Option<(&str, &str)> {
    let bytes = leaf.as_bytes();
    let mut split = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'-' && bytes.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
            split = Some(i);
        }
    }
    let i = split?;
    let (name, version) = (&leaf[..i], &leaf[i + 1..]);
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name, version))
}

/// Split a `<…>@<version>` leaf at the LAST `@` in its FINAL path component
/// (golang modules nest directories; composer leaves are `vendor/name@ver`).
fn split_at_version(leaf: &str) -> Option<(&str, &str)> {
    let at = leaf.rfind('@')?;
    // The `@` must be in the final component (a scope-`@` is at a component
    // start and never the last `@` of a well-formed leaf, but be strict).
    if leaf[at..].contains('/') {
        return None;
    }
    let (head, version) = (&leaf[..at], &leaf[at + 1..]);
    if head.is_empty() || version.is_empty() {
        return None;
    }
    Some((head, version))
}

/// Split a NuGet `<idLower>.<version>` leaf (already `.nupkg`-stripped) at the
/// version boundary: the version is the maximal trailing dotted run starting at
/// the FIRST `.`-delimited segment that begins with a digit (NuGet ids never
/// start a segment with a digit, versions always do — `Newtonsoft.Json.13.0.3`
/// → `("Newtonsoft.Json", "13.0.3")`, prerelease tails ride along). Heuristic
/// only; state.json is the ledger of record.
fn split_nuget_leaf(stem: &str) -> Option<(&str, &str)> {
    let mut split = None;
    for (i, _) in stem.match_indices('.') {
        if stem[i + 1..].starts_with(|c: char| c.is_ascii_digit()) {
            split = Some(i);
            break;
        }
    }
    let i = split?;
    let (name, version) = (&stem[..i], &stem[i + 1..]);
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name, version))
}

/// A Cargo copy sits under its UUID, optionally inside the one directory
/// pnpm skips during project discovery. No other nesting names a crate.
pub(crate) fn cargo_copy_leaf(leaf: &str) -> Option<&str> {
    let leaf = leaf.strip_prefix(".pnpm/").unwrap_or(leaf);
    is_safe_single_segment(leaf).then_some(leaf)
}

/// Reconstruct the base PURL from a vendored leaf. This is the orphan-sweep
/// FALLBACK identification (state.json is the ledger of record); `None` means
/// "unrecognisable — report, never delete by guess".
///
/// The leaf must be CLEAN (no lock-format suffix such as yarn's `#<sha1>` or
/// berry's `::locator=…`) and pypi dist names come back un-canonicalized;
/// `origin::vendored_leaf_purl` strips the former and canonicalizes
/// the latter for lockfile-discovered references.
pub(crate) fn leaf_to_purl(eco: &str, leaf: &str) -> Option<String> {
    match eco {
        "npm" => match leaf.strip_suffix(".tgz") {
            Some(stem) => {
                let (name, version) = split_name_version(stem)?;
                Some(format!("pkg:npm/{name}@{version}"))
            }
            None => {
                let (name, version) = super::vlt_lock_text::parse_vendored_dir_leaf(leaf)?;
                Some(format!("pkg:npm/{name}@{version}"))
            }
        },
        "cargo" => {
            let (name, version) = split_name_version(cargo_copy_leaf(leaf)?)?;
            Some(format!("pkg:cargo/{name}@{version}"))
        }
        "gem" => {
            let (name, version) = split_name_version(leaf)?;
            Some(format!("pkg:gem/{name}@{version}"))
        }
        "golang" => {
            let (module, version) = split_at_version(leaf)?;
            if !is_safe_multi_segment(module) || !is_safe_single_segment(version) {
                return None;
            }
            Some(format!("pkg:golang/{module}@{version}"))
        }
        "composer" => {
            let (path, version) = split_at_version(leaf)?;
            let (vendor, name) = path.split_once('/')?;
            if vendor.is_empty() || name.is_empty() || name.contains('/') {
                return None;
            }
            Some(format!("pkg:composer/{vendor}/{name}@{version}"))
        }
        "pypi" => {
            let Some(stem) = leaf.strip_suffix(".whl") else {
                // A server sdist: dist-version.(tar.gz|tgz|zip), split at the
                // last `-` as `pypi_distribution::matches` does.
                if !super::pypi_distribution::supported(leaf) {
                    return None;
                }
                let stem = [".tar.gz", ".tgz", ".zip"]
                    .iter()
                    .find_map(|suffix| leaf.strip_suffix(suffix))?;
                let (dist, version) = stem.rsplit_once('-')?;
                if dist.is_empty() || !version.starts_with(|c: char| c.is_ascii_digit()) {
                    return None;
                }
                return Some(format!("pkg:pypi/{dist}@{version}"));
            };
            // PEP 427 wheel filename: dist-version-(build-)?py-abi-plat.whl;
            // dist and version are the first two `-` segments (dist names
            // normalise `-` to `_`, so the split is unambiguous).
            let mut it = stem.splitn(3, '-');
            let dist = it.next()?;
            let version = it.next()?;
            it.next()?; // tags must exist
            if dist.is_empty() || version.is_empty() {
                return None;
            }
            Some(format!("pkg:pypi/{dist}@{version}"))
        }
        "nuget" => {
            // The file itself, or the same below `<idLower>/<version>/`,
            // where a rules_csharp hub has the package.
            let (below, file) = leaf.rsplit_once('/').unwrap_or(("", leaf));
            let stem = file.strip_suffix(".nupkg")?;
            let (name, version) = split_nuget_leaf(stem)?;
            let hub = below == format!("{name}/{version}");
            if !is_safe_single_segment(version) || !(below.is_empty() || hub) {
                return None;
            }
            Some(format!("pkg:nuget/{name}@{version}"))
        }
        "maven" => {
            // maven2 layout: `<g1>/…/<gN>/<artifactId>/<version>/<a>-<v>.jar`.
            // The last three components are `<artifactId>/<version>/<file>`;
            // everything before them is the dotted groupId. The filename must
            // spell out `<artifactId>-<version>.jar` (a consistency check).
            let stem = leaf.strip_suffix(".jar")?;
            let parts: Vec<&str> = stem.split('/').collect();
            // group (≥1) + artifact + version + filename-stem = ≥4 segments.
            if parts.len() < 4 {
                return None;
            }
            let file_stem = parts[parts.len() - 1];
            let version = parts[parts.len() - 2];
            let artifact = parts[parts.len() - 3];
            let group = parts[..parts.len() - 3].join(".");
            if group.is_empty() || artifact.is_empty() || version.is_empty() {
                return None;
            }
            if file_stem != format!("{artifact}-{version}") {
                return None;
            }
            if !is_safe_multi_segment(&super::jvm::layout::group_path(&group))
                || !is_safe_single_segment(artifact)
                || !is_safe_single_segment(version)
            {
                return None;
            }
            Some(format!("pkg:maven/{group}/{artifact}@{version}"))
        }
        _ => None,
    }
}

/// One swept vendored unit: the uuid dir and what could be learned about it.
#[derive(Debug)]
pub struct SweptVendorDir {
    pub eco: String,
    pub uuid: String,
    /// Absolute path of the uuid dir.
    pub dir: PathBuf,
    /// Base PURLs reconstructed from the leaves inside (may be empty when
    /// nothing inside parses — such a dir is reported, never auto-deleted
    /// unless its uuid is positively known stale).
    pub purls: Vec<String>,
}

/// Enumerate every `.socket/vendor/<eco>/<uuid>/` unit. Non-uuid-shaped dir
/// names are skipped fail-closed (we never touch what we can't positively
/// identify as ours). Used by reconcile and `--revert`'s orphan fallback.
pub async fn sweep_vendor_dirs(project_root: &Path) -> Vec<SweptVendorDir> {
    let mut out = Vec::new();
    let vendor_root = project_root.join(VENDOR_DIR);
    // A linked `.socket/vendor` makes every eco dir below it lstat as a
    // real dir, so the eco-level check alone would follow it.
    if !tokio::fs::symlink_metadata(&vendor_root)
        .await
        .is_ok_and(|meta| meta.is_dir())
    {
        return out;
    }
    for eco in ECOSYSTEM_DIRS {
        let eco_root = vendor_root.join(eco);
        // Symlink-strict at the eco level too (lstat, not stat): staging
        // creates these dirs itself and never writes symlinks, so a symlinked
        // eco dir cannot be ours — `read_dir` would follow it and the sweep
        // would enumerate (and let callers delete through) its target.
        match tokio::fs::symlink_metadata(&eco_root).await {
            Ok(meta) if meta.is_dir() => {}
            _ => continue,
        }
        for entry in list_dir_entries(&eco_root).await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_canonical_uuid(&name) {
                continue;
            }
            let dir = entry.path();
            // Symlink-strict (lstat, not stat): vendor staging never writes
            // symlinks, so a symlinked uuid dir cannot be ours — sweeping it
            // would read (and let callers delete through) its target.
            if !entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let purls = collect_leaf_purls(eco, &dir).await;
            out.push(SweptVendorDir {
                eco: (*eco).to_string(),
                uuid: name,
                dir,
                purls,
            });
        }
    }
    out
}

/// Reconstruct base PURLs from the leaves inside one uuid dir. Walks nested
/// directories until a component parses as a versioned leaf (the golang
/// module / composer vendor-name nesting), mirroring the go-patches walker.
async fn collect_leaf_purls(eco: &str, uuid_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(uuid_dir.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        for entry in list_dir_entries(&dir).await {
            let name = entry.file_name().to_string_lossy().into_owned();
            let leaf = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if let Some(purl) = leaf_to_purl(eco, &leaf) {
                out.push(purl);
                continue; // never recurse into a recognised unit
            }
            // Keep descending through structural levels (go module path
            // segments, composer vendor dirs, npm @scope dirs) up to a sane
            // depth bound. Symlink-strict like the go-patches walker: a
            // symlink in a committed unit is never ours and must not pull
            // out-of-tree paths into the walk.
            let is_real_dir = entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
            if is_real_dir && leaf.matches('/').count() < 8 {
                stack.push((entry.path(), leaf));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    #[test]
    fn vlt_dir_leaves_name_their_package() {
        for (leaf, want) in [
            (
                "left-pad-1.3.0/node_modules/left-pad",
                Some("pkg:npm/left-pad@1.3.0"),
            ),
            (
                "@s/b-2.0.0-rc.1/node_modules/@s/b",
                Some("pkg:npm/@s/b@2.0.0-rc.1"),
            ),
            (
                "base-64-1.0.0/node_modules/base-64",
                Some("pkg:npm/base-64@1.0.0"),
            ),
            (
                "a-1.0.0-1.0.0/node_modules/a-1.0.0",
                Some("pkg:npm/a-1.0.0@1.0.0"),
            ),
            ("@s/b-1.0.0/node_modules/@t/b", None),
            ("left-pad-1.3.0/node_modules/right-pad", None),
            ("left-pad-1.3/node_modules/left-pad", None),
            ("left-pad-1.3.0", None),
        ] {
            assert_eq!(leaf_to_purl("npm", leaf).as_deref(), want, "{leaf}");
        }
    }

    #[tokio::test]
    async fn the_sweep_recognizes_a_vlt_dir_and_never_descends_into_it() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join(format!(
            ".socket/vendor/npm/{UUID}/@s/b-1.0.0/node_modules/@s/b"
        ));
        tokio::fs::create_dir_all(pkg.join("node_modules/dep-9.9.9/node_modules/dep"))
            .await
            .unwrap();
        tokio::fs::write(
            tmp.path()
                .join(format!(".socket/vendor/npm/{UUID}/.gitignore")),
            "",
        )
        .await
        .unwrap();
        let swept = sweep_vendor_dirs(tmp.path()).await;
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].purls, ["pkg:npm/@s/b@1.0.0"]);
    }

    #[test]
    fn uuid_dir_is_validated() {
        assert_eq!(
            vendor_uuid_dir_rel("npm", UUID).as_deref(),
            Some(".socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f")
        );
        assert!(vendor_uuid_dir_rel("npm", "../../escape").is_none());
        assert!(vendor_uuid_dir_rel("npm", "9F6B2C4E-1D3A-4F6B-8C2D-7E5A9B1C3D5F").is_none());
        assert!(
            vendor_uuid_dir_rel("jsr", UUID).is_none(),
            "unknown eco dir"
        );
    }

    /// `ecosystem_dir_for_purl` derives the dir from `Ecosystem::cli_name()`.
    /// The dir is an on-disk contract (committed vendor paths), so every
    /// classification must land inside `ECOSYSTEM_DIRS` — a cli_name rename
    /// must fail here rather than silently move the vendor layout. JSR stays
    /// backend-less.
    #[test]
    fn ecosystem_dir_matches_contract_dirs() {
        for eco in Ecosystem::all() {
            let purl = format!("pkg:{}/example@1.0.0", eco.cli_name());
            match ecosystem_dir_for_purl(&purl) {
                Some(dir) => {
                    assert_eq!(dir, eco.cli_name());
                    assert!(
                        ECOSYSTEM_DIRS.contains(&dir),
                        "dir {dir:?} missing from ECOSYSTEM_DIRS"
                    );
                }
                None => {
                    assert_eq!(*eco, Ecosystem::Deno, "only deno lacks a vendor backend");
                }
            }
        }
        assert_eq!(ecosystem_dir_for_purl("pkg:jsr/@std/path@0.220.0"), None);
        assert_eq!(ecosystem_dir_for_purl("pkg:unknown/foo@1.0"), None);
    }

    #[test]
    fn recovery_parses_every_lockfile_spelling() {
        // npm file: spec
        let p = parse_vendor_path(&format!(
            "file:.socket/vendor/npm/{UUID}/lodash-4.17.21.tgz"
        ))
        .unwrap();
        assert_eq!((p.eco.as_str(), p.uuid.as_str()), ("npm", UUID));
        assert_eq!(p.leaf, "lodash-4.17.21.tgz");

        // go.mod replace target
        let p = parse_vendor_path(&format!(
            "./.socket/vendor/golang/{UUID}/github.com/foo/bar@v1.4.2"
        ))
        .unwrap();
        assert_eq!(p.eco, "golang");
        assert_eq!(p.leaf, "github.com/foo/bar@v1.4.2");

        // composer dist url with trailing slash
        let p = parse_vendor_path(&format!(
            ".socket/vendor/composer/{UUID}/monolog/monolog@2.9.1/"
        ))
        .unwrap();
        assert_eq!(p.leaf, "monolog/monolog@2.9.1");

        // nuget flat-folder feed .nupkg
        let p = parse_vendor_path(&format!(
            ".socket/vendor/nuget/{UUID}/newtonsoft.json.13.0.3.nupkg"
        ))
        .unwrap();
        assert_eq!(p.eco, "nuget");
        assert_eq!(p.leaf, "newtonsoft.json.13.0.3.nupkg");

        // maven2 nested repo path (group as dirs → artifact → version → jar)
        let p = parse_vendor_path(&format!(
            ".socket/vendor/maven/{UUID}/org/apache/commons/commons-text/1.10.0/commons-text-1.10.0.jar"
        ))
        .unwrap();
        assert_eq!(p.eco, "maven");
        assert_eq!(
            p.leaf,
            "org/apache/commons/commons-text/1.10.0/commons-text-1.10.0.jar"
        );

        // cargo config path, backslashes (Windows spelling)
        let p =
            parse_vendor_path(&format!(".socket\\vendor\\cargo\\{UUID}\\serde-1.0.190")).unwrap();
        assert_eq!(
            (p.eco.as_str(), p.leaf.as_str()),
            ("cargo", "serde-1.0.190")
        );

        // Rejections: bad uuid, unknown eco, non-boundary anchor.
        assert!(parse_vendor_path(".socket/vendor/npm/not-a-uuid/x.tgz").is_none());
        assert!(parse_vendor_path(&format!(".socket/vendor/jsr/{UUID}/x")).is_none());
        assert!(parse_vendor_path(&format!("x.socket/vendor/npm/{UUID}/y.tgz")).is_none());
    }

    /// N5: the writers' ownership parse claims only THIS project's
    /// `.socket/vendor/`. A sibling checkout's store (`../.socket/vendor/…`),
    /// an absolute path, or a sub-project's own store is recognized only
    /// by [`recognize_vendor_path_anywhere`], which nothing rewrites by.
    #[test]
    fn ownership_parse_is_root_anchored() {
        let leaf = "six-1.16.0-py2.py3-none-any.whl";
        for foreign in [
            format!("../.socket/vendor/pypi/{UUID}/{leaf}"),
            format!("file:../.socket/vendor/pypi/{UUID}/{leaf}"),
            format!("./../.socket/vendor/pypi/{UUID}/{leaf}"),
            format!("..\\.socket\\vendor\\pypi\\{UUID}\\{leaf}"),
            format!("../sibling/.socket/vendor/pypi/{UUID}/{leaf}"),
            format!("/home/ci/other/.socket/vendor/pypi/{UUID}/{leaf}"),
            format!("sub/.socket/vendor/pypi/{UUID}/{leaf}"),
            format!("sub/../.socket/vendor/pypi/{UUID}/{leaf}"),
        ] {
            assert!(parse_vendor_path(&foreign).is_none(), "{foreign}");
            assert!(parse_vendor_reference(&foreign).is_none(), "{foreign}");
            assert!(
                parse_vendor_locator(&format!("six@{foreign}")).is_none(),
                "{foreign}"
            );
            assert!(
                recognize_vendor_path_anywhere(&foreign).is_some_and(|p| p.uuid == UUID),
                "{foreign}"
            );
        }
        // From a file below the root, `..` back to exactly the root is ours;
        // past the root, or short of it, is not.
        let up_two = format!("file:../../.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        assert!(parse_vendor_path_from("packages/a", &up_two).is_some());
        assert!(parse_vendor_path_from("packages", &up_two).is_none());
        assert!(parse_vendor_path_from("a/b/c", &up_two).is_none());
        assert!(parse_vendor_path(&up_two).is_none());
        // Locators cut the package name, scoped or not.
        for locator in [
            format!("left-pad@file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz::locator=a%40workspace%3A."),
            format!("@s/left-pad@file:.socket/vendor/npm/{UUID}/@s/left-pad-1.3.0.tgz"),
            format!("./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
        ] {
            assert!(parse_vendor_locator(&locator).is_some(), "{locator}");
        }
        // pnpm <= 8's machine-absolute specifier is the one absolute
        // spelling a writer may claim; never with `..` in it.
        let abs = format!("/home/ci/app/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        assert!(parse_vendor_path_or_machine_absolute(&abs).is_some());
        assert!(parse_vendor_path_or_machine_absolute(&format!("file:{abs}")).is_some());
        // Review finding 7: a Windows checkout's drive-absolute specifier
        // reads as machine-absolute on every OS (a lock written on Windows
        // reverts on Linux CI); a drive path with `..` still does not.
        for windows in [
            format!("C:\\Users\\ci\\app\\.socket\\vendor\\npm\\{UUID}\\left-pad-1.3.0.tgz"),
            format!("file:D:/ci/app/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
        ] {
            assert!(
                parse_vendor_path_or_machine_absolute(&windows).is_some_and(|p| p.uuid == UUID),
                "{windows}"
            );
        }
        assert!(parse_vendor_path_or_machine_absolute(&format!(
            "C:/ci/app/../other/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
        ))
        .is_none());
        assert!(parse_vendor_path_or_machine_absolute(&format!(
            "app/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
        ))
        .is_none());
        assert!(parse_vendor_path_or_machine_absolute(&format!(
            "/home/ci/app/../other/.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
        ))
        .is_none());
        assert!(parse_vendor_path_or_machine_absolute(&format!(
            "../.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
        ))
        .is_none());
    }

    /// `parse_vendor_reference` is `parse_vendor_path`'s grammar plus the
    /// bare uuid dir (NuGet's feed, Maven's repository); `parse_vendor_path`
    /// itself still needs a leaf.
    #[test]
    fn parse_vendor_reference_accepts_the_uuid_dir_itself() {
        for s in [
            format!(".socket/vendor/nuget/{UUID}"),
            format!(".socket/vendor/nuget/{UUID}/"),
            format!(".socket\\vendor\\nuget\\{UUID}"),
        ] {
            let p = parse_vendor_reference(&s).unwrap_or_else(|| panic!("{s}"));
            assert_eq!(
                (p.eco.as_str(), p.uuid.as_str(), p.leaf.as_str()),
                ("nuget", UUID, "")
            );
            assert!(parse_vendor_path(&s).is_none(), "{s}");
        }
        let p = parse_vendor_reference(&format!(".socket/vendor/npm/{UUID}/a/b.tgz")).unwrap();
        assert_eq!(p.leaf, "a/b.tgz");
        assert!(parse_vendor_reference(".socket/vendor/nuget").is_none());
        assert!(parse_vendor_reference(".socket/vendor/nuget/not-a-uuid").is_none());
        assert!(parse_vendor_reference(&format!(".socket/vendor/maven2/{UUID}")).is_none());
        assert!(parse_vendor_reference(&format!("x.socket/vendor/nuget/{UUID}")).is_none());
    }

    /// The re-vendor carry-forward matches wiring keys ACROSS a patch-uuid
    /// change when the key embeds the vendored path (berry's `file:` locator
    /// key), and only byte-equal otherwise.
    #[test]
    fn wiring_key_matching_is_uuid_agnostic_for_vendored_paths() {
        const UUID2: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        let berry_key = |uuid: &str| {
            format!(
                "\"left-pad@file:./.socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz\
                 ::locator=vendor-spike%40workspace%3A.\""
            )
        };
        // Same key always matches; uuid-only difference matches too.
        assert!(wiring_key_matches(&berry_key(UUID), &berry_key(UUID)));
        assert!(wiring_key_matches(&berry_key(UUID), &berry_key(UUID2)));
        assert!(!wiring_key_matches(&berry_key(UUID), &berry_key("*")));
        // A different package leaf (other name/version) never matches.
        assert!(!wiring_key_matches(
            &berry_key(UUID),
            &format!(
                "\"is-odd@file:./.socket/vendor/npm/{UUID2}/is-odd-1.0.0.tgz\
                 ::locator=vendor-spike%40workspace%3A.\""
            )
        ));
        // Keys with no vendored path only match byte-equal (classic block
        // keys, npm lock paths, bare names).
        assert!(wiring_key_matches("left-pad@^1.3.0", "left-pad@^1.3.0"));
        assert!(!wiring_key_matches("left-pad@^1.3.0", "left-pad@~1.3.0"));
        // A vendored-path key never matches a non-vendored one.
        assert!(!wiring_key_matches(&berry_key(UUID), "left-pad@^1.3.0"));
        // Non-canonical uuid levels are not normalized (fail-closed).
        assert!(!wiring_key_matches(
            ".socket/vendor/npm/not-a-uuid/x.tgz",
            &format!(".socket/vendor/npm/{UUID}/x.tgz")
        ));
    }

    /// Fail-closed arms of the uuid normalizer: a key whose vendored path is
    /// truncated at the anchor (nothing, or no uuid level, after
    /// `.socket/vendor/`) or names an eco dir outside `ECOSYSTEM_DIRS` must
    /// NOT be uuid-normalized — such keys only ever match byte-equal.
    #[test]
    fn wiring_key_matching_fails_closed_on_truncated_and_unknown_eco_keys() {
        const UUID2: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        // Key ends at the anchor: no eco/uuid follows, so nothing normalizes
        // and different prefixes never match…
        assert!(!wiring_key_matches(
            "x@file:.socket/vendor/",
            "y@file:.socket/vendor/"
        ));
        // …while the byte-equal fast path still matches the same key.
        assert!(wiring_key_matches(
            "x@file:.socket/vendor/",
            "x@file:.socket/vendor/"
        ));
        // A single component after the anchor (no uuid level) is truncated
        // too: byte-equal only.
        assert!(!wiring_key_matches(
            ".socket/vendor/npm",
            ".socket/vendor/gem"
        ));
        // An eco dir not in ECOSYSTEM_DIRS (jsr has no vendor backend): the
        // uuid level must NOT be normalized away, so a uuid-only difference
        // is a mismatch…
        let jsr_key = |uuid: &str| format!("x@file:.socket/vendor/jsr/{uuid}/x.tgz");
        assert!(!wiring_key_matches(&jsr_key(UUID), &jsr_key(UUID2)));
        // …and again byte-equal still matches.
        assert!(wiring_key_matches(&jsr_key(UUID), &jsr_key(UUID)));
    }

    #[test]
    fn leaf_round_trips() {
        // npm, incl. scoped and digit-bearing names + prerelease versions.
        assert_eq!(
            leaf_to_purl("npm", "lodash-4.17.21.tgz").as_deref(),
            Some("pkg:npm/lodash@4.17.21")
        );
        assert_eq!(
            leaf_to_purl("npm", "@scope/pkg-1.2.3.tgz").as_deref(),
            Some("pkg:npm/@scope/pkg@1.2.3")
        );
        assert_eq!(
            leaf_to_purl("npm", "base-64-1.0.0.tgz").as_deref(),
            Some("pkg:npm/base-64@1.0.0")
        );
        assert_eq!(
            leaf_to_purl("npm", "foo-1.0.0-beta.1.tgz").as_deref(),
            Some("pkg:npm/foo@1.0.0-beta.1")
        );
        assert_eq!(
            leaf_to_purl("cargo", ".pnpm/serde-1.0.190").as_deref(),
            Some("pkg:cargo/serde@1.0.190")
        );
        assert_eq!(leaf_to_purl("cargo", "nested/serde-1.0.190"), None);
        assert_eq!(leaf_to_purl("cargo", ".pnpm/.pnpm/serde-1.0.190"), None);
        // cargo / gem
        assert_eq!(
            leaf_to_purl("cargo", "serde-1.0.190").as_deref(),
            Some("pkg:cargo/serde@1.0.190")
        );
        assert_eq!(
            leaf_to_purl("gem", "rack-3.2.6").as_deref(),
            Some("pkg:gem/rack@3.2.6")
        );
        // golang nested module
        assert_eq!(
            leaf_to_purl("golang", "github.com/foo/bar@v1.4.2").as_deref(),
            Some("pkg:golang/github.com/foo/bar@v1.4.2")
        );
        // composer
        assert_eq!(
            leaf_to_purl("composer", "monolog/monolog@2.9.1").as_deref(),
            Some("pkg:composer/monolog/monolog@2.9.1")
        );
        // pypi wheel
        assert_eq!(
            leaf_to_purl("pypi", "six-1.16.0-py2.py3-none-any.whl").as_deref(),
            Some("pkg:pypi/six@1.16.0")
        );
        // nuget nupkg: split at the first digit-leading dotted segment, so a
        // dotted id (Newtonsoft.Json) keeps its dots and the version rides the
        // trailing run.
        assert_eq!(
            leaf_to_purl("nuget", "newtonsoft.json.13.0.3.nupkg").as_deref(),
            Some("pkg:nuget/newtonsoft.json@13.0.3")
        );
        assert_eq!(
            leaf_to_purl("nuget", "contoso.widgets.2.0.0-rc1.nupkg").as_deref(),
            Some("pkg:nuget/contoso.widgets@2.0.0-rc1")
        );
        assert!(
            leaf_to_purl("nuget", "no-version-here.nupkg").is_none(),
            ".nupkg with no version-leading segment is unparseable"
        );
        // maven2 nested jar: dotted group recovered from the path dirs, the
        // version from the second-to-last component, cross-checked against the
        // filename stem.
        assert_eq!(
            leaf_to_purl(
                "maven",
                "org/apache/commons/commons-text/1.10.0/commons-text-1.10.0.jar"
            )
            .as_deref(),
            Some("pkg:maven/org.apache.commons/commons-text@1.10.0")
        );
        // A single-segment group still round-trips.
        assert_eq!(
            leaf_to_purl("maven", "single/app/1.0.0/app-1.0.0.jar").as_deref(),
            Some("pkg:maven/single/app@1.0.0")
        );
        // A filename that does not spell <artifact>-<version>.jar is rejected.
        assert!(
            leaf_to_purl("maven", "org/apache/commons-text/1.10.0/wrong-1.10.0.jar").is_none(),
            "filename stem must match <artifact>-<version>"
        );
        // Too few path segments (no group) is unparseable.
        assert!(leaf_to_purl("maven", "app/1.0.0/app-1.0.0.jar").is_none());
        // Unparseable leaves are None, not garbage.
        assert!(leaf_to_purl("npm", "noversion.tgz").is_none());
        assert!(leaf_to_purl("golang", "no-version-here").is_none());
        assert!(
            leaf_to_purl("pypi", "six-1.16.0.whl").is_none(),
            "tags required"
        );
    }

    /// Fail-closed rejection arms of `leaf_to_purl` and its splitters: every
    /// leaf below is a legal (creatable) file/dir name in a tamper-able
    /// committed tree, and every one must come back `None` — report, never
    /// delete by guess — rather than a garbage or coordinate-unsafe PURL.
    #[test]
    fn leaf_to_purl_fails_closed_on_adversarial_leaves() {
        // npm: a file literally named `-1.2.3.tgz` splits at index 0 leaving
        // the name empty.
        assert!(leaf_to_purl("npm", "-1.2.3.tgz").is_none());
        // golang: the last `@` must sit in the FINAL component (an npm-style
        // scope dir planted under golang/ has it in the first)…
        assert!(leaf_to_purl("golang", "@scope/foo").is_none());
        // …and an empty module or empty version is rejected.
        assert!(leaf_to_purl("golang", "@v1.0.0").is_none());
        assert!(leaf_to_purl("golang", "foo@").is_none());
        // golang: coordinate-safety guard — backslash in the module, colon in
        // the version (both would poison downstream path joins).
        assert!(leaf_to_purl("golang", "a\\b@v1.0.0").is_none());
        assert!(leaf_to_purl("golang", "foo@v1:0").is_none());
        // composer: empty vendor, empty name, nested (slashed) name.
        assert!(leaf_to_purl("composer", "/name@1.0").is_none());
        assert!(leaf_to_purl("composer", "vendor/@1.0").is_none());
        assert!(leaf_to_purl("composer", "a/b/c@1.0").is_none());
        // pypi: empty dist and empty version are both legal wheel-ish
        // filenames.
        assert!(leaf_to_purl("pypi", "-1.0-py3-none-any.whl").is_none());
        assert!(leaf_to_purl("pypi", "six--py3-none-any.whl").is_none());
        // nuget: empty id (first `.` at index 0 followed by a digit), and a
        // nested leaf whose recovered version would span a `/`.
        assert!(leaf_to_purl("nuget", ".1.2.3.nupkg").is_none());
        assert!(leaf_to_purl("nuget", "foo.1.0/evil.nupkg").is_none());
        // Below `<idLower>/<version>/`, where a rules_csharp hub has the
        // package, and below no other directory.
        assert_eq!(
            leaf_to_purl("nuget", "foo.bar/1.0.0-rc1/foo.bar.1.0.0-rc1.nupkg").as_deref(),
            Some("pkg:nuget/foo.bar@1.0.0-rc1")
        );
        for elsewhere in [
            "foo.bar/2.0.0/foo.bar.1.0.0.nupkg",
            "other/1.0.0/foo.bar.1.0.0.nupkg",
            "a/foo.bar/1.0.0/foo.bar.1.0.0.nupkg",
            "1.0.0/foo.bar.1.0.0.nupkg",
        ] {
            assert!(leaf_to_purl("nuget", elsewhere).is_none(), "{elsewhere}");
        }
        // maven: an empty group component, and an unsafe group (colon).
        assert!(leaf_to_purl("maven", "/app/1.0.0/app-1.0.0.jar").is_none());
        assert!(leaf_to_purl("maven", "a:b/x/1.0/x-1.0.jar").is_none());
        // An eco with no vendor backend (deno) never parses.
        assert!(leaf_to_purl("deno", "x-1.0.0").is_none());
    }

    /// A server sdist is a vendored pypi leaf too: `dist-version` split at
    /// the last `-`, so a legacy hyphenated dist name keeps its hyphens.
    #[test]
    fn leaf_to_purl_names_vendored_pypi_sdists() {
        for leaf in ["six-1.16.0.tar.gz", "six-1.16.0.tgz", "six-1.16.0.zip"] {
            assert_eq!(
                leaf_to_purl("pypi", leaf).as_deref(),
                Some("pkg:pypi/six@1.16.0"),
                "{leaf}"
            );
        }
        assert_eq!(
            leaf_to_purl("pypi", "python-dateutil-2.8.2.tar.gz").as_deref(),
            Some("pkg:pypi/python-dateutil@2.8.2")
        );
        for leaf in [
            "-1.0.tar.gz",
            "six-.tar.gz",
            "six.tar.gz",
            "six-v1.tar.gz",
            "six-1.0.tar.bz2",
            "six 1-1.0.tar.gz",
        ] {
            assert!(leaf_to_purl("pypi", leaf).is_none(), "{leaf}");
        }
    }

    #[tokio::test]
    async fn sweep_finds_units_and_skips_non_uuid_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // A recognisable npm unit, a nested golang unit, and junk.
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/npm/{UUID}")))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(format!(".socket/vendor/npm/{UUID}/lodash-4.17.21.tgz")),
            b"x",
        )
        .await
        .unwrap();
        tokio::fs::create_dir_all(root.join(format!(
            ".socket/vendor/golang/{UUID}/github.com/foo/bar@v1.4.2"
        )))
        .await
        .unwrap();
        tokio::fs::create_dir_all(root.join(".socket/vendor/npm/not-a-uuid"))
            .await
            .unwrap();

        let swept = sweep_vendor_dirs(root).await;
        assert_eq!(swept.len(), 2, "junk dir skipped: {swept:?}");
        let npm = swept.iter().find(|s| s.eco == "npm").unwrap();
        assert_eq!(npm.purls, vec!["pkg:npm/lodash@4.17.21".to_string()]);
        let go = swept.iter().find(|s| s.eco == "golang").unwrap();
        assert_eq!(
            go.purls,
            vec!["pkg:golang/github.com/foo/bar@v1.4.2".to_string()]
        );
        assert_eq!(go.uuid, UUID);
    }

    /// SECURITY: the vendor tree is committed and tamper-able, and vendor
    /// staging never writes symlinks — so a symlink anywhere under
    /// `.socket/vendor/` cannot be ours. The sweep must be symlink-strict
    /// (like the go-patches walker it mirrors): never descend through a
    /// symlinked dir inside a unit, and never sweep a symlinked uuid dir —
    /// otherwise a committed `link -> /` makes the sweep read arbitrary
    /// out-of-tree paths and attribute purls found there to the unit.
    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_never_follows_symlinks_out_of_the_vendor_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // An outside tree containing a perfectly parseable npm leaf.
        let outside = root.join("outside");
        tokio::fs::create_dir_all(&outside).await.unwrap();
        tokio::fs::write(outside.join("lodash-4.17.21.tgz"), b"x")
            .await
            .unwrap();

        // A real uuid dir whose CONTENTS include a symlink to the outside dir.
        let unit = root.join(format!(".socket/vendor/npm/{UUID}"));
        tokio::fs::create_dir_all(&unit).await.unwrap();
        std::os::unix::fs::symlink(&outside, unit.join("esc")).unwrap();

        // A uuid dir that IS a symlink to the outside dir.
        tokio::fs::create_dir_all(root.join(".socket/vendor/cargo"))
            .await
            .unwrap();
        std::os::unix::fs::symlink(
            &outside,
            root.join(".socket/vendor/cargo/11111111-2222-4333-8444-555555555555"),
        )
        .unwrap();

        let swept = sweep_vendor_dirs(root).await;
        assert!(
            !swept.iter().any(|s| s.eco == "cargo"),
            "symlinked uuid dir must not be swept as a unit: {swept:?}"
        );
        let npm = swept.iter().find(|s| s.eco == "npm").unwrap();
        assert!(
            npm.purls.is_empty(),
            "purls must never be reconstructed through a symlink: {:?}",
            npm.purls
        );
    }

    /// SECURITY: same posture one level up — the ECOSYSTEM dir itself may be
    /// a committed symlink (`.socket/vendor/npm -> <outside>`). `read_dir`
    /// follows directory symlinks, so an unguarded sweep enumerates uuid-shaped
    /// dirs at the target and the orphan sweep deletes through the link.
    /// Vendor staging creates eco dirs itself and never writes symlinks, so a
    /// symlinked eco dir cannot be ours and must be skipped whole.
    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_never_follows_a_symlinked_ecosystem_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // An outside tree shaped exactly like a vendor eco dir: a uuid dir
        // holding a parseable leaf.
        let outside = root.join("outside");
        tokio::fs::create_dir_all(outside.join(UUID)).await.unwrap();
        tokio::fs::write(outside.join(UUID).join("lodash-4.17.21.tgz"), b"x")
            .await
            .unwrap();

        tokio::fs::create_dir_all(root.join(".socket/vendor"))
            .await
            .unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".socket/vendor/npm")).unwrap();

        let swept = sweep_vendor_dirs(root).await;
        assert!(
            swept.is_empty(),
            "a symlinked eco dir must not be swept (callers delete through it): {swept:?}"
        );
    }

    /// #664: each linked level is found, outermost first; real dirs, a
    /// missing tree and a non-canonical uuid report nothing.
    #[cfg(unix)]
    #[test]
    fn vendor_dir_symlink_finds_the_outermost_linked_level() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join(UUID)).unwrap();

        let real = tmp.path().join("real");
        assert_eq!(
            vendor_dir_symlink(&real, "npm", Some(UUID)),
            None,
            "missing tree"
        );
        std::fs::create_dir_all(real.join(".socket/vendor/npm").join(UUID)).unwrap();
        assert_eq!(
            vendor_dir_symlink(&real, "npm", Some(UUID)),
            None,
            "real dirs"
        );

        let eco = tmp.path().join("eco");
        std::fs::create_dir_all(eco.join(".socket/vendor")).unwrap();
        symlink(&outside, eco.join(".socket/vendor/npm")).unwrap();
        assert_eq!(
            vendor_dir_symlink(&eco, "npm", Some(UUID)).as_deref(),
            Some(".socket/vendor/npm")
        );
        assert_eq!(vendor_dir_symlink(&eco, "pypi", Some(UUID)), None);

        let unit = tmp.path().join("unit");
        std::fs::create_dir_all(unit.join(".socket/vendor/npm")).unwrap();
        symlink(
            outside.join(UUID),
            unit.join(".socket/vendor/npm").join(UUID),
        )
        .unwrap();
        assert_eq!(
            vendor_dir_symlink(&unit, "npm", Some(UUID)),
            Some(format!(".socket/vendor/npm/{UUID}"))
        );
        assert_eq!(vendor_dir_symlink(&unit, "npm", Some("not-a-uuid")), None);

        // `jvm` entries are maven-backed: the maven unit and the JVM
        // repository tree are both checked.
        let jvm = tmp.path().join("jvm");
        std::fs::create_dir_all(jvm.join(".socket/vendor")).unwrap();
        symlink(&outside, jvm.join(".socket/vendor/maven")).unwrap();
        assert_eq!(
            vendor_dir_symlink(&jvm, "jvm", Some(UUID)).as_deref(),
            Some(".socket/vendor/maven")
        );
        let tree = tmp.path().join("tree");
        std::fs::create_dir_all(tree.join(".socket/vendor/maven")).unwrap();
        symlink(&outside, tree.join(".socket/vendor/maven2")).unwrap();
        for eco in ["jvm", "maven"] {
            assert_eq!(
                vendor_dir_symlink(&tree, eco, Some(UUID)).as_deref(),
                Some(".socket/vendor/maven2"),
                "{eco}"
            );
        }
        let gradle = tmp.path().join("gradle");
        std::fs::create_dir_all(gradle.join(".socket/vendor/maven2")).unwrap();
        symlink(&outside, gradle.join(".socket/vendor/gradle")).unwrap();
        for eco in ["jvm", "maven"] {
            assert_eq!(
                vendor_dir_symlink(&gradle, eco, Some(UUID)).as_deref(),
                Some(".socket/vendor/gradle"),
                "{eco}"
            );
        }

        let vendor = tmp.path().join("vendor");
        std::fs::create_dir_all(vendor.join(".socket")).unwrap();
        symlink(&outside, vendor.join(".socket/vendor")).unwrap();
        assert_eq!(
            vendor_dir_symlink(&vendor, "jvm", None).as_deref(),
            Some(".socket/vendor")
        );

        // #887: `.socket` itself shared with another project. Every
        // ecosystem (known or not, with or without a uuid) reports it.
        let shared = tmp.path().join("shared-socket");
        std::fs::create_dir_all(shared.join("vendor/npm").join(UUID)).unwrap();
        let linked = tmp.path().join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        symlink(&shared, linked.join(".socket")).unwrap();
        for (eco, uuid) in [("npm", Some(UUID)), ("jvm", None), ("nope", None)] {
            assert_eq!(
                vendor_dir_symlink(&linked, eco, uuid).as_deref(),
                Some(".socket"),
                "{eco}"
            );
        }
    }

    /// #664: a linked `.socket/vendor` makes every eco dir below it lstat
    /// as a real dir, so the sweep must stop at the vendor level too.
    #[cfg(unix)]
    #[tokio::test]
    async fn sweep_never_follows_a_symlinked_vendor_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let outside = root.join("outside");
        tokio::fs::create_dir_all(outside.join("npm").join(UUID))
            .await
            .unwrap();
        tokio::fs::write(
            outside.join("npm").join(UUID).join("lodash-4.17.21.tgz"),
            b"x",
        )
        .await
        .unwrap();
        tokio::fs::create_dir_all(root.join(".socket"))
            .await
            .unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".socket/vendor")).unwrap();

        let swept = sweep_vendor_dirs(root).await;
        assert!(
            swept.is_empty(),
            "a linked vendor dir is never swept: {swept:?}"
        );
    }
}
