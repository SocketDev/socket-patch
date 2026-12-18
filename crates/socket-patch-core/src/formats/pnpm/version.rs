//! Which pnpm a project runs, as far as its files say, and whether that
//! pnpm breaks on a root-only `pnpm-workspace.yaml` (#734).
//!
//! pnpm 9.0.0 through 10.4.x treat any pnpm-workspace.yaml as a workspace
//! whose root is the workspace dir, so after one is created for a
//! single-package project, `pnpm add <pkg>` refuses with
//! ERR_PNPM_ADDING_TO_ROOT unless it is given `-w`. 10.5.0 is the first
//! release that adds at the root of a root-only workspace (measured on
//! 9.0.0, 9.7.1, 9.15.9, 10.0.0–10.4.1 failing and 10.5.0+ passing). Those
//! versions also read nothing the modes would write there: `trustLockfile`
//! is a pnpm >= 11 setting, and `overrides:` in pnpm-workspace.yaml is read
//! from 10.5.1 on (older ones read package.json `pnpm.overrides`, see
//! [`OverrideSource`]).
//!
//! The evidence is read conservatively, because a wrong "skip" loses a
//! setting pnpm >= 11 needs: every present source must pin pnpm inside
//! 9.0–10.4. A source that names a later pnpm, a range reaching past 10.4,
//! one that does not parse, or no source at all keeps the file. The sources
//! are the installed `node_modules/.modules.yaml` `packageManager` (the pnpm
//! that last installed) and package.json `packageManager`,
//! `devEngines.packageManager` and `engines.pnpm`; a pin for another tool
//! is no evidence either way.

use crate::formats::text::strip_bom;
use crate::utils::package_manager::pinned_version;

/// `(major, minor)`; patch levels never matter here.
type MajorMinor = (u64, u64);

/// The pnpm releases that refuse `pnpm add` in a root-only workspace.
fn breaks_root_only_workspace((lo, hi): (MajorMinor, MajorMinor)) -> bool {
    lo >= (9, 0) && hi < (10, 5)
}

/// `(major, minor, patch)`.
type Release = (u64, u64, u64);

/// Whether pnpm `release` matches a build decision (`allowBuilds`,
/// `onlyBuiltDependencies`) against a `file:` tarball's own id
/// (`name@file:<spec>`), which is also the first release that accepts such
/// a key at all. The change landed in 11.5.3 and was backported to
/// 10.34.2: older releases match the package name, and from at least 10.20
/// on refuse a `file:` key with ERR_PNPM_INVALID_VERSION_UNION (#1597;
/// measured on 9.15.9, 10.0.0, 10.20.0, 10.30.0, 10.34.1, 10.34.2, 10.34.7,
/// 11.5.2, 11.5.3, 11.28.7 and 12.15.0).
fn matches_file_ids(release: Release) -> bool {
    match release.0 {
        ..=9 => false,
        10 => release >= (10, 34, 2),
        11 => release >= (11, 5, 3),
        _ => true,
    }
}

/// The inclusive `(major, minor)` span a version spec admits: an exact
/// version (`9.15.9`, `=9.15.9`, `v9.15.9`, a prerelease), `^X.Y.Z`,
/// `~X.Y.Z`, or a wildcard (`9`, `9.x`, `10.4.x`, `9.*`). `None` for
/// anything else (comparators, unions, hyphen ranges, junk).
fn version_span(spec: &str) -> Option<(MajorMinor, MajorMinor)> {
    version_bounds(spec).map(|(lo, hi)| ((lo.0, lo.1), (hi.0, hi.1)))
}

/// [`version_span`] at patch precision. A prerelease counts as its
/// release.
fn version_bounds(spec: &str) -> Option<(Release, Release)> {
    let spec = spec.trim();
    let (op, rest) = match spec.as_bytes().first()? {
        b'^' => ('^', &spec[1..]),
        b'~' => ('~', &spec[1..]),
        b'=' => ('=', &spec[1..]),
        _ => ('=', spec),
    };
    let rest = rest.strip_prefix('v').unwrap_or(rest);
    let core = rest.split(['-', '+']).next()?;
    let wild = |part: &str| matches!(part, "x" | "X" | "*");
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor = match parts.next() {
        None => None,
        Some(part) if wild(part) => None,
        Some(part) => Some(part.parse::<u64>().ok()?),
    };
    let patch = match parts.next() {
        None => None,
        Some(part) if wild(part) => None,
        Some(part) => Some(part.parse::<u64>().ok()?),
    };
    if parts.next().is_some() {
        return None;
    }
    const MAX: u64 = u64::MAX;
    Some(match (op, minor, patch) {
        (_, None, _) => ((major, 0, 0), (major, MAX, MAX)),
        ('^', Some(minor), patch) if major > 0 => {
            ((major, minor, patch.unwrap_or(0)), (major, MAX, MAX))
        }
        ('=', Some(minor), Some(patch)) => ((major, minor, patch), (major, minor, patch)),
        (_, Some(minor), patch) => ((major, minor, patch.unwrap_or(0)), (major, minor, MAX)),
    })
}

/// Every pnpm version pin the project's files carry, as `(where, spec)`.
fn pnpm_pins(
    package_json: Option<&str>,
    modules_yaml: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut pins = Vec::new();
    if let Some(spec) =
        modules_yaml.and_then(|text| super::modules_yaml::field(text, "packageManager"))
    {
        if let Some(version) = pinned_version(&spec, "pnpm") {
            pins.push(("node_modules/.modules.yaml", version.to_string()));
        }
    }
    let Some(pkg) = package_json
        .and_then(|text| serde_json::from_str::<serde_json::Value>(strip_bom(text)).ok())
    else {
        return pins;
    };
    if let Some(version) = pkg
        .get("packageManager")
        .and_then(|v| v.as_str())
        .and_then(|spec| pinned_version(spec, "pnpm"))
    {
        pins.push(("package.json packageManager", version.to_string()));
    }
    let dev_engines = pkg.get("devEngines").and_then(|d| d.get("packageManager"));
    let entries: Vec<&serde_json::Value> = match dev_engines {
        Some(serde_json::Value::Array(items)) => items.iter().collect(),
        Some(entry) => vec![entry],
        None => Vec::new(),
    };
    for entry in entries {
        if entry.get("name").and_then(|n| n.as_str()) == Some("pnpm") {
            // No version admits every pnpm: kept as an unparseable pin.
            let version = entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
            pins.push(("package.json devEngines", version.to_string()));
        }
    }
    if let Some(range) = pkg.get("engines").and_then(|e| e.get("pnpm")) {
        pins.push((
            "package.json engines.pnpm",
            range.as_str().unwrap_or("").to_string(),
        ));
    }
    pins
}

/// When every pnpm pin the project carries (at least one) is a release that
/// refuses `pnpm add` in a root-only workspace, the pins as prose
/// (``pnpm@9.15.9 (node_modules/.modules.yaml)``): creating a
/// pnpm-workspace.yaml would then turn the single-package project into a
/// workspace that pnpm reads nothing from. `None` keeps today's scaffold.
pub fn root_only_workspace_breaks_add(
    package_json: Option<&str>,
    modules_yaml: Option<&str>,
) -> Option<String> {
    let pins = pnpm_pins(package_json, modules_yaml);
    let all_break = !pins.is_empty()
        && pins
            .iter()
            .all(|(_, spec)| version_span(spec).is_some_and(breaks_root_only_workspace));
    all_break.then(|| {
        pins.iter()
            .map(|(source, spec)| format!("pnpm@{spec} ({source})"))
            .collect::<Vec<_>>()
            .join(", ")
    })
}

/// Where a pnpm release reads the overrides it resolves with. pnpm
/// installs a lock only when the lock's `overrides:` equal the ones it
/// reads here (`ERR_PNPM_LOCKFILE_CONFIG_MISMATCH` on a frozen install
/// otherwise, and a plain install resolves afresh and takes the registry
/// release), so this is where a vendored override has to be declared.
///
/// Measured with a vendored `left-pad` (#2382). pnpm 8.15.9, 9.15.9,
/// 10.2.0, 10.4.1 and 10.5.0 install the lock only with the override in
/// package.json. pnpm 10.5.1, 10.5.2, 10.6.0, 10.9.0, 10.13.1, 10.20.0 and
/// 10.28.0 also install it with the override in pnpm-workspace.yaml
/// `overrides:` alone, but 10.28.0 does not while package.json declares
/// overrides that lack it: those are read in place of the workspace
/// file's. pnpm 11.29.0 and 12.23.0 install it only with the override in
/// the workspace file.
///
/// package.json's overrides are `pnpm.overrides` over the top-level
/// `resolutions` (9.15.9 and 10.28.0 install the lock with the override
/// in `resolutions` alone, 11.29.0 does not), and declaring none is the
/// same as an empty table (10.5.1 and 10.28.0 read the workspace file
/// beside `"overrides": {}`, 10.28.0 does not beside a `resolutions`
/// entry of the project's own).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideSource {
    /// pnpm older than 10.5.1: package.json alone.
    Manifest,
    /// pnpm 10.5.1 through 10.x: package.json's overrides when it declares
    /// any, else pnpm-workspace.yaml `overrides:`.
    ManifestElseWorkspace,
    /// pnpm 11 and newer: pnpm-workspace.yaml `overrides:` alone.
    Workspace,
    /// The project's files do not say which of those its pnpm is: either
    /// map counts, the side that withholds no working wiring.
    Unstated,
}

impl OverrideSource {
    /// The source every release in `lo..=hi` reads; `None` when the span
    /// crosses a boundary.
    fn of((lo, hi): (Release, Release)) -> Option<Self> {
        const WORKSPACE_READ: Release = (10, 5, 1);
        const MANIFEST_IGNORED: Release = (11, 0, 0);
        if hi < WORKSPACE_READ {
            Some(OverrideSource::Manifest)
        } else if lo >= MANIFEST_IGNORED {
            Some(OverrideSource::Workspace)
        } else if lo >= WORKSPACE_READ && hi < MANIFEST_IGNORED {
            Some(OverrideSource::ManifestElseWorkspace)
        } else {
            None
        }
    }

    /// Whether this pnpm reads an override that package.json declares
    /// (`manifest`) or the workspace file declares (`workspace`);
    /// `manifest_table` says package.json declares any override at all.
    pub fn reads(self, manifest: bool, workspace: bool, manifest_table: bool) -> bool {
        match self {
            OverrideSource::Manifest => manifest,
            OverrideSource::ManifestElseWorkspace if manifest_table => manifest,
            OverrideSource::ManifestElseWorkspace | OverrideSource::Workspace => workspace,
            OverrideSource::Unstated => manifest || workspace,
        }
    }
}

/// The [`OverrideSource`]s the pnpm pins package.json commits state
/// (`packageManager`, `devEngines.packageManager`, `engines.pnpm`), each
/// with its pin as prose (``pnpm@9.15.9 (package.json packageManager)``),
/// one entry per source; empty when no pin states one.
///
/// A pin states a source when every release it admits reads the same one
/// (an exact version, `~11.29.0`, `9.x`); a range that reaches across a
/// boundary (`>=9`, `^10.4.0`) or does not parse states none and is left
/// out. Pins that state different sources are all returned: a declaration
/// counts when a pnpm the project names reads it.
///
/// The install record (`node_modules/.modules.yaml`) is not read here. It
/// is not committed, so the same commit would verify on one machine and
/// fail on another, by whichever pnpm last installed there.
pub fn pinned_override_sources(package_json: Option<&str>) -> Vec<(OverrideSource, String)> {
    let mut stated: Vec<(OverrideSource, String)> = Vec::new();
    for (source, spec) in pnpm_pins(package_json, None) {
        let Some(reads) = version_bounds(&spec).and_then(OverrideSource::of) else {
            continue;
        };
        if stated.iter().all(|(known, _)| *known != reads) {
            stated.push((reads, format!("pnpm@{spec} ({source})")));
        }
    }
    stated
}

/// Where each pnpm that governs a project's settings reads its overrides,
/// with its pin as prose: the release that installed the project
/// (`node_modules/.modules.yaml`) and the one package.json's
/// `packageManager` pins, the two the pnpm major is read from
/// (`pinned_pnpm_major`), here at the precision the override maps need.
/// Only one exact version names a release: pnpm writes nothing else into
/// its record, and it does not switch to a `packageManager` such as
/// `pnpm@10` ("not a valid version"; it installs with the pnpm that
/// runs).
///
/// With the lock off nothing fails when an override is declared where a
/// pnpm does not read it: it installs the registry release and exits 0.
/// pnpm also switches to the `packageManager` release by itself, so a
/// record and a pin that differ are the pnpm that installed the tree and
/// the one that installs it next. Both are returned, for a caller that
/// asks every one of them to read the override, where
/// [`pinned_override_sources`] counts a declaration that any pnpm the
/// commit names reads.
pub(crate) fn governing_override_sources(
    package_json: Option<&str>,
    modules_yaml: Option<&str>,
) -> Vec<(OverrideSource, String)> {
    const GOVERNING: [&str; 2] = ["node_modules/.modules.yaml", "package.json packageManager"];
    pnpm_pins(package_json, modules_yaml)
        .into_iter()
        .filter(|(source, _)| GOVERNING.contains(source))
        .filter_map(|(source, spec)| {
            let (lo, hi) = version_bounds(&spec)?;
            let reads = OverrideSource::of((lo, hi)).filter(|_| lo == hi)?;
            Some((reads, format!("pnpm@{spec} ({source})")))
        })
        .collect()
}

/// The oldest pnpm hosted mode routes a patched package through a named
/// registry for ([`registry_route_pins`]).
pub const REGISTRY_ROUTE_FLOOR: (u64, u64) = (11, 20);

/// What a project's pnpm pins say about [`REGISTRY_ROUTE_FLOOR`]
/// ([`registry_route_pins`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRoutePins {
    /// Every pin the project carries (at least one) admits only pnpm 11.20
    /// or newer.
    Proven,
    /// The project carries no pnpm pin: nothing says which pnpm installs
    /// it.
    Unpinned,
    /// A pin admits an older pnpm, or does not parse.
    NotProven,
}

/// Whether the project's pnpm pins prove that every pnpm that installs it
/// is 11.20 or newer, the releases hosted mode routes a patched package
/// through a named registry for.
///
/// pnpm verifies a lock entry against a named registry from 11.10 on, but
/// a declared registry alone does not keep the entry: a command that
/// resolves again (`pnpm add`, `update`, `dedupe`) asks the default
/// registry and puts the upstream tarball back. Which entries survive
/// `pnpm add` under a bare declaration depends on the release and on the
/// package (11.10.0–11.28.13 drop them; 12.0.0–12.16.0 keep them;
/// 12.19.0–12.22.0 drop one whose subtree has peer dependencies), and none
/// survives `update` or `dedupe`. So the scan also overrides the release
/// with its registry (`name@version` → `socket-<id>:version`), which
/// makes pnpm resolve it there every time, and writes the lock pnpm
/// writes for that override ([`super::registry_alias`]). pnpm 11.20.0,
/// 11.25.0, 11.28.13, 12.0.0, 12.4.2, 12.10.0, 12.16.0, 12.19.0, 12.21.0
/// and 12.22.0 write that lock byte for byte alike and keep the routed
/// entries across `add`, `update`, `dedupe` and `install --fix-lockfile`
/// (12.0.0 has no such flag); 11.10.0 and 11.15.0 write another lock for
/// the same override. Anything short of proof of 11.20 leaves the project
/// on `trustLockfile`. The measurements are in
/// `docs/testing/pnpm-compatibility.md`.
///
/// The evidence is every pin [`root_only_workspace_breaks_add`] reads. A
/// pin proves the floor when the lowest version it admits is 11.20 or
/// higher ([`range_floor`]): an exact version, `^11.20.0`, `>=12.4`,
/// `12 || 13`. A range that reaches below it (`>=11`, `^11`), one that
/// does not parse, or pins that disagree prove nothing.
pub fn registry_route_pins(
    package_json: Option<&str>,
    modules_yaml: Option<&str>,
) -> RegistryRoutePins {
    registry_route_settings(package_json, modules_yaml).pins
}

/// The registry declarations that all the project's pnpm versions can
/// read. pnpm 11.23 introduced URL-keyed prefixes and pnpm 13 removed
/// namedRegistries. A v9 lock can survive a change of version pin.
pub(crate) struct RegistryRouteSettings {
    pub pins: RegistryRoutePins,
    pub named: bool,
    pub prefixes: bool,
}

pub(crate) fn registry_route_settings(
    package_json: Option<&str>,
    modules_yaml: Option<&str>,
) -> RegistryRouteSettings {
    let pins = pnpm_pins(package_json, modules_yaml);
    let mut settings = RegistryRouteSettings {
        pins: if pins.is_empty() {
            RegistryRoutePins::Unpinned
        } else {
            RegistryRoutePins::Proven
        },
        named: true,
        prefixes: true,
    };
    for (_, spec) in pins {
        let Some(floor) = range_floor(&spec) else {
            settings.pins = RegistryRoutePins::NotProven;
            continue;
        };
        if floor < REGISTRY_ROUTE_FLOOR {
            settings.pins = RegistryRoutePins::NotProven;
        }
        settings.prefixes &= floor >= (11, 23);
        settings.named &= stays_below(&spec, (13, 0));
    }
    settings
}

/// How the pnpm that installs a project matches an `allowBuilds` approval
/// against a release hosted mode routed through a named registry
/// ([`routed_build_keys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutedBuildKeys {
    /// By the id it installs the release as (`name@socket-<id>:version`):
    /// every pin admits only pnpm 12 or newer.
    ById,
    /// By the package's name: every pin admits only pnpm 11.
    ByName,
    /// The pins do not say which: none, one that reaches across the two
    /// majors, or one that does not parse.
    Unknown,
}

/// Which `allowBuilds` key approves the install script of a package routed
/// through a named registry, by the pnpm pins the project commits
/// (package.json `packageManager`, `devEngines.packageManager`,
/// `engines.pnpm`).
///
/// pnpm 12 matches a `true` against the id the routed release is installed
/// as, so one under the name (`name`, `name@version`) stops applying and
/// every install fails with ERR_PNPM_IGNORED_BUILDS. pnpm 11 matches the
/// name, and refuses a file that holds the id's key
/// (ERR_PNPM_INVALID_VERSION_UNION). No set of keys installs on both
/// (measured on 11.20.0, 11.29.0, 12.0.0 and 12.25.1), so a project is
/// given the id's key only on proof of pnpm 12, and proof is what every
/// checkout shares: the installed `node_modules/.modules.yaml` says which
/// pnpm one machine last ran, not which one installs the project
/// elsewhere, and is not read here. Every pnpm 11 is taken to match the
/// name, as the first and the last release of the route's range do
/// (11.20.0 and 11.29.0, the newest when this was measured); a later 11.x
/// that matched the id would need its own boundary here, as
/// [`matches_file_ids`] has for `file:` ids.
pub fn routed_build_keys(package_json: Option<&str>) -> RoutedBuildKeys {
    const FLOOR: MajorMinor = (12, 0);
    let pins = pnpm_pins(package_json, None);
    if pins.is_empty() {
        RoutedBuildKeys::Unknown
    } else if pins
        .iter()
        .all(|(_, spec)| range_floor(spec).is_some_and(|floor| floor >= FLOOR))
    {
        RoutedBuildKeys::ById
    } else if pins.iter().all(|(_, spec)| stays_below(spec, FLOOR)) {
        RoutedBuildKeys::ByName
    } else {
        RoutedBuildKeys::Unknown
    }
}

/// Whether every version the range `spec` admits is below `limit`.0: each
/// `||` alternative holds a comparator that ends below it (a version, `^`,
/// `~` or wildcard span, `<=V`, `<V`, or the high end of `A - B`). `false`
/// for a range this reader cannot follow.
fn stays_below(spec: &str, limit: MajorMinor) -> bool {
    let limit: Release = (limit.0, limit.1, 0);
    spec.split("||").all(|alternative| {
        let Some(tokens) = comparators(alternative) else {
            return false;
        };
        if let [low, dash, high] = tokens.as_slice() {
            if dash == "-" {
                return version_bounds(low).is_some()
                    && version_bounds(high).is_some_and(|(_, top)| top < limit);
            }
        }
        let mut below = false;
        for token in &tokens {
            let (bound, inclusive) = if let Some(rest) = token.strip_prefix("<=") {
                (rest, true)
            } else if let Some(rest) = token.strip_prefix('<') {
                (rest, false)
            } else if let Some(rest) = token.strip_prefix(">=").or(token.strip_prefix('>')) {
                if version_bounds(rest).is_none() {
                    return false;
                }
                continue;
            } else {
                (token.as_str(), true)
            };
            let Some((bottom, top)) = version_bounds(bound) else {
                return false;
            };
            below |= if inclusive {
                top < limit
            } else {
                bottom <= limit
            };
        }
        below
    })
}

/// The lowest `(major, minor)` a version range admits: the lowest floor of
/// its `||` alternatives. `None` for a range this reader cannot follow,
/// which a caller must not take for a floor.
fn range_floor(spec: &str) -> Option<MajorMinor> {
    spec.split("||")
        .map(alternative_floor)
        .try_fold(None::<MajorMinor>, |lowest, floor| {
            let floor = floor?;
            Some(Some(lowest.map_or(floor, |lowest| lowest.min(floor))))
        })
        .flatten()
}

/// The comparators of one `||` alternative, an operator that stands apart
/// from its version (`>= 12`) joined to it; `None` for an empty alternative
/// or a dangling operator.
fn comparators(alternative: &str) -> Option<Vec<String>> {
    let mut tokens: Vec<String> = Vec::new();
    let mut operator = "";
    for word in alternative.split_whitespace() {
        if matches!(word, ">=" | ">" | "<=" | "<" | "=" | "^" | "~") {
            if !operator.is_empty() {
                return None;
            }
            operator = word;
        } else {
            tokens.push(format!("{operator}{word}"));
            operator = "";
        }
    }
    (operator.is_empty() && !tokens.is_empty()).then_some(tokens)
}

/// The floor of one `||` alternative: its comparators all hold, so the
/// highest of their floors. A version ([`version_span`]: exact, `^`, `~`,
/// wildcard), `>=` and `>` give one (`>` is read as `>=`, which is never
/// too high), `<` and `<=` give none, and `A - B` starts at `A`.
fn alternative_floor(alternative: &str) -> Option<MajorMinor> {
    let tokens = comparators(alternative)?;
    if let [low, dash, high] = tokens.as_slice() {
        if dash == "-" {
            version_span(high)?;
            return version_span(low).map(|(floor, _)| floor);
        }
    }
    let mut floor = (0, 0);
    for token in &tokens {
        let lower = token.strip_prefix(">=").or_else(|| token.strip_prefix('>'));
        let upper = token.strip_prefix("<=").or_else(|| token.strip_prefix('<'));
        let (this, _) = version_span(lower.or(upper).unwrap_or(token))?;
        if upper.is_none() {
            floor = floor.max(this);
        }
    }
    Some(floor)
}

/// Whether the npm range `spec` admits the exact release `version`: what
/// decides if pnpm applies a `name@version` override to a dependency that
/// asks for `spec` (it intersects the two). `None` when either cannot be
/// read here, which a caller must not take for an answer: a tag, a
/// `workspace:` / `catalog:` / `npm:` specifier, a URL, or a prerelease on
/// either side (npm matches those by rules of their own).
pub(crate) fn range_admits(spec: &str, version: &str) -> Option<bool> {
    let plain = |text: &str| !text.contains(['-', '+']);
    let release = version_bounds(version)
        .filter(|(lo, hi)| lo == hi && plain(version))?
        .0;
    let mut admitted = false;
    for alternative in spec.split("||") {
        let tokens = comparators(alternative)?;
        let hyphen = match tokens.as_slice() {
            [low, dash, high] if dash == "-" => Some((low, high)),
            _ => None,
        };
        let this = if let Some((low, high)) = hyphen {
            if !plain(low) || !plain(high) {
                return None;
            }
            version_bounds(low)?.0 <= release && release <= version_bounds(high)?.1
        } else {
            let mut all = true;
            for token in &tokens {
                if !plain(token) {
                    return None;
                }
                if matches!(token.as_str(), "*" | "x" | "X") {
                    continue;
                }
                let bounds = |text: &str| version_bounds(text);
                all &= if let Some(rest) = token.strip_prefix(">=") {
                    release >= bounds(rest)?.0
                } else if let Some(rest) = token.strip_prefix('>') {
                    release > bounds(rest)?.1
                } else if let Some(rest) = token.strip_prefix("<=") {
                    release <= bounds(rest)?.1
                } else if let Some(rest) = token.strip_prefix('<') {
                    release < bounds(rest)?.0
                } else {
                    let (lo, hi) = bounds(token)?;
                    lo <= release && release <= hi
                };
            }
            all
        };
        admitted |= this;
    }
    Some(admitted)
}

/// Whether pnpm applies an override keyed `name@version` to a dependency
/// that asks for `spec`. pnpm intersects the two as semver ranges, and a
/// specifier that is no semver range (a dist-tag, `workspace:`, `npm:`,
/// `file:`, `link:`, a git or tarball URL) intersects nothing, so the
/// dependency is left alone. `None` when this reader cannot tell: a
/// `catalog:` specifier (pnpm reads the catalog's range instead) or a
/// range [`range_admits`] cannot follow.
pub(crate) fn override_applies(spec: &str, version: &str) -> Option<bool> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Some(true);
    }
    if spec.starts_with("catalog:") {
        return None;
    }
    if spec.contains([':', '/']) {
        return Some(false);
    }
    // One word with no operator is a range only when it is a version,
    // whole or partial (`1`, `1.x`, `v1.4.2`, `1.4.2-rc.1`). Any other
    // plain word is a dist-tag, however much it looks like a version
    // (`v2-latest`, `18-canary`): npm refuses a tag that reads as a range.
    // The verdict stops at a plain word: npm reads build metadata and a
    // stray `*` out of a range (`1+build`), so a word that holds either
    // and is no version is left to the range reader.
    let word_with = |more: &[char]| {
        spec.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || more.contains(&c))
    };
    if word_with(&['+', '*']) {
        match partial_version(spec) {
            // A wildcard in every part (`x`, `x.x`, `X.x.x`) is the range
            // `*` spelled out.
            Some(PartialVersion::Any) => return range_admits("*", version),
            None if word_with(&[]) => return Some(false),
            _ => {}
        }
    }
    range_admits(spec, version)
}

/// What [`partial_version`] found a one-word specifier to be.
enum PartialVersion {
    /// Every part is a wildcard and nothing follows them.
    Any,
    /// Any other version, whole or partial.
    Other,
}

/// Reads `word` as one version in npm's range grammar: leading `v`s
/// (any number before a partial or wildcard version, at most one before
/// three numbers), then one to three dot parts that are each a number or
/// a wildcard (`x`, `X`, `*`), and after three parts an optional
/// prerelease or build tail. `None` for any other word. Compared with
/// node-semver's `validRange` (7.3.8 to 7.8.6) over 1.1 million words
/// built from a version's characters: none that reads `None` here and
/// holds no `+` or `*` is a range there.
fn partial_version(word: &str) -> Option<PartialVersion> {
    let unprefixed = word.trim_start_matches('v');
    let prefix = word.len() - unprefixed.len();
    let (core, tail) = match unprefixed.find(['-', '+']) {
        Some(at) => (&unprefixed[..at], Some(&unprefixed[at + 1..])),
        None => (unprefixed, None),
    };
    let wildcard = |part: &str| matches!(part, "x" | "X" | "*");
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 3 || !parts.iter().all(|part| wildcard(part) || number(part)) {
        return None;
    }
    // `vv1.4.2` is no range to npm, though `vv1.4` and `vv1.4.x` are.
    if prefix > 1 && parts.len() == 3 && parts.iter().all(|part| number(part)) {
        return None;
    }
    match tail {
        Some(tail) if parts.len() < 3 || tail.is_empty() => None,
        None if parts.iter().all(|part| wildcard(part)) => Some(PartialVersion::Any),
        _ => Some(PartialVersion::Other),
    }
}

/// Whether the pnpm the project runs matches build decisions against a
/// vendored `file:` id (see [`matches_file_ids`]): `Some(true)` when every
/// pin that parses admits only such a release, `Some(false)` when every one
/// admits only older ones, `None` without a parseable pin or when they
/// disagree.
pub fn matches_file_id_build_keys(
    package_json: Option<&str>,
    modules_yaml: Option<&str>,
) -> Option<bool> {
    // A span decides when both ends agree within one major (the answer is
    // monotonic inside a major, not across the 10 → 11 boundary).
    let decided = |(lo, hi): (Release, Release)| {
        (lo.0 == hi.0 && matches_file_ids(lo) == matches_file_ids(hi)).then(|| matches_file_ids(lo))
    };
    let mut answers = pnpm_pins(package_json, modules_yaml)
        .iter()
        .filter_map(|(_, spec)| version_bounds(spec))
        .map(decided)
        .collect::<Vec<_>>()
        .into_iter();
    let first = answers.next()??;
    answers.all(|a| a == Some(first)).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2372: the committed pins decide which `allowBuilds` key approves a
    /// routed package's install script. Proof of pnpm 12 or of pnpm 11 is
    /// every pin on one side; anything else, and what one machine last
    /// installed with, proves nothing.
    #[test]
    fn committed_pins_say_how_a_routed_approval_is_matched() {
        let pm = |spec: &str| format!(r#"{{"packageManager":"pnpm@{spec}"}}"#);
        let engines = |range: &str| format!(r#"{{"engines":{{"pnpm":"{range}"}}}}"#);
        let keys = |manifest: &str| routed_build_keys(Some(manifest));
        for by_id in [
            pm("12.0.0"),
            pm("12.25.1+sha512.abc"),
            pm("13.1.0"),
            engines("^12.4.0"),
            engines(">=12"),
            engines(">= 12.4 <14"),
            engines("12 || 13"),
            engines("12.x"),
            r#"{"devEngines":{"packageManager":{"name":"pnpm","version":">=12.0.0"}}}"#.to_string(),
        ] {
            assert_eq!(keys(&by_id), RoutedBuildKeys::ById, "{by_id}");
        }
        for by_name in [
            pm("11.20.0"),
            pm("11.29.0"),
            engines("^11.20.0"),
            engines("~11.28.0"),
            engines("11"),
            engines(">=11.20 <12"),
            engines(">=11.20 <12.0.0"),
            engines(">=11.20 <=11.29"),
            engines("11.20.0 - 11.29.0"),
            engines("10 || 11"),
        ] {
            assert_eq!(keys(&by_name), RoutedBuildKeys::ByName, "{by_name}");
        }
        for unknown in [
            "{}".to_string(),
            engines(">=11.20"),
            engines(">=11"),
            engines("11 || 12"),
            engines(">=11.20 <12.5"),
            // An upper bound inside 12.0 admits 12.0.0.
            engines(">=11.20 <12.0.1"),
            engines(">=11.20 <=12.0.0"),
            engines("11.20.0 - 12.0.0"),
            engines("11.20.0 - 12.4.0"),
            engines("latest"),
            engines(""),
            r#"{"devEngines":{"packageManager":{"name":"pnpm"}}}"#.to_string(),
            // Pins that disagree.
            r#"{"packageManager":"pnpm@12.25.1","engines":{"pnpm":">=11.20"}}"#.to_string(),
            r#"{"packageManager":"pnpm@11.29.0","engines":{"pnpm":">=12"}}"#.to_string(),
            // A pin for another tool is none.
            r#"{"packageManager":"yarn@4.19.0"}"#.to_string(),
        ] {
            assert_eq!(keys(&unknown), RoutedBuildKeys::Unknown, "{unknown}");
        }
        assert_eq!(routed_build_keys(None), RoutedBuildKeys::Unknown);
        assert_eq!(
            keys(r#"{"packageManager":"pnpm@12.25.1","engines":{"pnpm":">=12"}}"#),
            RoutedBuildKeys::ById
        );
    }

    /// #1918: a YAML `.modules.yaml` is read like every other pnpm settings
    /// file: the last top-level key wins, comments are not part of the value.
    #[test]
    fn modules_yaml_pin_reads_the_last_key() {
        let pins = |text: &str| pnpm_pins(None, Some(text));
        let text = "packageManager: pnpm@9.0.0\npackageManager: pnpm@11.0.0 # newer\n";
        let want = vec![("node_modules/.modules.yaml", "11.0.0".to_string())];
        assert_eq!(pins(text), want);
        assert_eq!(pins("packageManager: 'pnpm@11.0.0'\n"), want);
        assert_eq!(pins("{\"packageManager\":\"pnpm@11.0.0\"}"), want);
    }

    /// #2403: the pnpm releases that govern a project's settings are the
    /// one that installed it and the `packageManager` pin, and where each
    /// reads overrides follows its release. `engines` and `devEngines`
    /// name what may install, not what does.
    #[test]
    fn the_governing_pnpm_releases_are_the_install_record_and_the_pin() {
        use OverrideSource::{Manifest, ManifestElseWorkspace, Workspace};

        let pm = |spec: &str| format!("{{\"packageManager\":\"pnpm@{spec}\"}}");
        let sources = |package_json: Option<&str>, modules_yaml: Option<&str>| {
            governing_override_sources(package_json, modules_yaml)
                .into_iter()
                .map(|(source, _)| source)
                .collect::<Vec<_>>()
        };
        for (spec, want) in [
            ("8.15.9", Manifest),
            ("10.5.0", Manifest),
            ("10.5.1", ManifestElseWorkspace),
            ("10.28.0+sha512.abc", ManifestElseWorkspace),
            ("11.0.0", Workspace),
        ] {
            assert_eq!(sources(Some(&pm(spec)), None), [want], "{spec}");
            assert_eq!(sources(None, Some(&pm(spec))), [want], "record {spec}");
        }
        // Both are returned, the record first, each with its pin.
        assert_eq!(
            governing_override_sources(Some(&pm("10.4.1")), Some(&pm("10.28.0"))),
            [
                (
                    ManifestElseWorkspace,
                    "pnpm@10.28.0 (node_modules/.modules.yaml)".to_string()
                ),
                (
                    Manifest,
                    "pnpm@10.4.1 (package.json packageManager)".to_string()
                ),
            ]
        );
        // Not one exact version (pnpm does not switch to it), another
        // tool's pin, a range of pnpm releases, or nothing.
        for spec in ["10", "10.4", "^10.6.0", "~10.4.0", "next"] {
            assert!(sources(Some(&pm(spec)), None).is_empty(), "{spec}");
            assert_eq!(
                sources(Some(&pm(spec)), Some(&pm("10.28.0"))),
                [ManifestElseWorkspace],
                "{spec} beside a record"
            );
        }
        assert!(sources(Some(r#"{"packageManager":"yarn@4.5.0"}"#), Some("{}")).is_empty());
        assert!(sources(Some(r#"{"engines":{"pnpm":"10.4.1"}}"#), None).is_empty());
        assert!(sources(None, None).is_empty());
    }

    #[test]
    fn file_id_build_keys_start_at_10_34_2_and_11_5_3() {
        let pm = |spec: &str| format!("{{\"packageManager\":\"pnpm@{spec}\"}}");
        for (spec, want) in [
            ("10.34.2", Some(true)),
            ("10.34.7+sha512.abc", Some(true)),
            ("11.28.7", Some(true)),
            ("11.5.3", Some(true)),
            ("11.5.2", Some(false)),
            ("11.2.0", Some(false)),
            ("11.0.0", Some(false)),
            ("12.0.0-rc.1", Some(true)),
            ("10.34.1", Some(false)),
            ("10.20.0", Some(false)),
            ("9.15.9", Some(false)),
        ] {
            assert_eq!(
                matches_file_id_build_keys(Some(&pm(spec)), None),
                want,
                "{spec}"
            );
        }
        // Ranges admitting both sides, or no pin, decide nothing.
        let engines = |range: &str| format!("{{\"engines\":{{\"pnpm\":\"{range}\"}}}}");
        assert_eq!(
            matches_file_id_build_keys(Some(&engines("^10.30.0")), None),
            None
        );
        assert_eq!(
            matches_file_id_build_keys(Some(&engines("^10.34.2")), None),
            Some(true)
        );
        assert_eq!(
            matches_file_id_build_keys(Some(&engines("~10.34.1")), None),
            None
        );
        // 11.0–11.5.2 predate the change despite sorting after 10.34.2.
        assert_eq!(
            matches_file_id_build_keys(Some(&engines("^11.0.0")), None),
            None
        );
        assert_eq!(
            matches_file_id_build_keys(Some(&engines("^11.5.3")), None),
            Some(true)
        );
        assert_eq!(
            matches_file_id_build_keys(Some(&engines("~11.4.0")), None),
            Some(false)
        );
        assert_eq!(
            matches_file_id_build_keys(Some(&engines(">=10")), None),
            None
        );
        assert_eq!(matches_file_id_build_keys(Some("{}"), None), None);
        // The pnpm that last installed counts; a disagreeing pin undoes it.
        let modules = r#"{"packageManager":"pnpm@11.28.7"}"#;
        assert_eq!(matches_file_id_build_keys(None, Some(modules)), Some(true));
        assert_eq!(
            matches_file_id_build_keys(Some(&pm("10.20.0")), Some(modules)),
            None
        );
    }

    #[test]
    fn version_span_reads_exact_caret_tilde_and_wildcards() {
        for (spec, span) in [
            ("9.15.9", Some(((9, 15), (9, 15)))),
            ("=10.4.1", Some(((10, 4), (10, 4)))),
            ("v10.0.0-rc.3", Some(((10, 0), (10, 0)))),
            ("^9.15.0", Some(((9, 15), (9, u64::MAX)))),
            ("~10.4.1", Some(((10, 4), (10, 4)))),
            ("9.x", Some(((9, 0), (9, u64::MAX)))),
            ("9", Some(((9, 0), (9, u64::MAX)))),
            ("10.4.x", Some(((10, 4), (10, 4)))),
            (">=9", None),
            ("9 || 10", None),
            ("9.0.0 - 10.4.0", None),
            ("", None),
            ("latest", None),
        ] {
            assert_eq!(version_span(spec), span, "{spec}");
        }
    }

    #[test]
    fn breaks_root_only_workspace_on_9_0_through_10_4() {
        let at = |major, minor| breaks_root_only_workspace(((major, minor), (major, minor)));
        assert!(!at(8, 15));
        assert!(at(9, 0));
        assert!(at(10, 4));
        assert!(!at(10, 5));
        assert!(!at(11, 0));
        // `^10.2.0` reaches 10.5+, `^9.0.0` stays below 10.
        assert!(!breaks_root_only_workspace(
            version_span("^10.2.0").unwrap()
        ));
        assert!(breaks_root_only_workspace(version_span("^9.0.0").unwrap()));
    }

    #[test]
    fn every_source_is_read() {
        let breaks = |pkg: Option<&str>, modules: Option<&str>| {
            root_only_workspace_breaks_add(pkg, modules).is_some()
        };
        // .modules.yaml, YAML (pnpm 9) and JSON (pnpm 10) spellings.
        let yaml = "hoistPattern:\n  - '*'\nlayoutVersion: 5\npackageManager: pnpm@9.15.9\n";
        assert_eq!(
            root_only_workspace_breaks_add(None, Some(yaml)).as_deref(),
            Some("pnpm@9.15.9 (node_modules/.modules.yaml)")
        );
        assert!(breaks(None, Some("packageManager: 'pnpm@9.0.0'\r\n")));
        assert!(breaks(
            None,
            Some(r#"{"layoutVersion":5,"packageManager":"pnpm@10.4.1"}"#)
        ));
        assert!(!breaks(None, Some(r#"{"packageManager":"pnpm@10.5.0"}"#)));
        // package.json packageManager, with Corepack's hash suffix and a BOM.
        assert!(breaks(
            Some("\u{feff}{\"packageManager\":\"pnpm@10.4.1+sha512.abc==\"}"),
            None
        ));
        assert!(!breaks(Some(r#"{"packageManager":"pnpm@11.0.0"}"#), None));
        // devEngines, object and array forms.
        assert!(breaks(
            Some(r#"{"devEngines":{"packageManager":{"name":"pnpm","version":"^9.15.0"}}}"#),
            None
        ));
        assert!(breaks(
            Some(
                r#"{"devEngines":{"packageManager":[{"name":"npm","version":"11"},{"name":"pnpm","version":"10.4.x"}]}}"#
            ),
            None
        ));
        // `10.x` reaches 10.5+, which reads the file.
        assert!(!breaks(
            Some(r#"{"devEngines":{"packageManager":{"name":"pnpm","version":"10.x"}}}"#),
            None
        ));
        assert!(!breaks(
            Some(r#"{"devEngines":{"packageManager":{"name":"pnpm"}}}"#),
            None
        ));
        // engines.pnpm.
        assert!(breaks(Some(r#"{"engines":{"pnpm":"~9.15.0"}}"#), None));
        assert!(!breaks(Some(r#"{"engines":{"pnpm":">=9"}}"#), None));
    }

    /// A patched package is routed through a named registry only on proof
    /// of pnpm 11.20 or newer: every pin present (at least one) admits
    /// nothing older. No pin at all is told apart from a pin that proves
    /// nothing.
    #[test]
    fn the_registry_route_floor_is_proven_only_by_every_pin() {
        use RegistryRoutePins::{NotProven, Proven, Unpinned};
        for pkg in [
            r#"{"packageManager":"pnpm@11.20.0"}"#,
            r#"{"packageManager":"pnpm@11.28.13"}"#,
            r#"{"packageManager":"pnpm@12.0.0"}"#,
            r#"{"packageManager":"pnpm@12.22.0+sha512.abc=="}"#,
            r#"{"packageManager":"pnpm@13.0.1"}"#,
            r#"{"engines":{"pnpm":"^11.20.0"}}"#,
            r#"{"engines":{"pnpm":"~11.25.0"}}"#,
            r#"{"engines":{"pnpm":">=11.20"}}"#,
            r#"{"engines":{"pnpm":">=11.20.0 <13"}}"#,
            r#"{"engines":{"pnpm":"^12.4.0"}}"#,
            r#"{"engines":{"pnpm":"12"}}"#,
            r#"{"engines":{"pnpm":">=12"}}"#,
            r#"{"engines":{"pnpm":">=12.4.0"}}"#,
            r#"{"engines":{"pnpm":">12"}}"#,
            r#"{"engines":{"pnpm":">=12 <14"}}"#,
            r#"{"engines":{"pnpm":">= 12.4.0 <14"}}"#,
            r#"{"engines":{"pnpm":"12 || 13"}}"#,
            r#"{"engines":{"pnpm":"^11.20.0 || ^12.0.0"}}"#,
            r#"{"engines":{"pnpm":"^12.0.0 || >=13.2"}}"#,
            r#"{"engines":{"pnpm":"11.20.0 - 13.5.0"}}"#,
            r#"{"devEngines":{"packageManager":{"name":"pnpm","version":"~12.4.2"}}}"#,
        ] {
            assert_eq!(registry_route_pins(Some(pkg), None), Proven, "{pkg}");
        }
        assert_eq!(
            registry_route_pins(None, Some("packageManager: pnpm@12.22.0\n")),
            Proven
        );
        assert_eq!(
            registry_route_pins(
                Some(r#"{"packageManager":"pnpm@11.28.13"}"#),
                Some(r#"{"packageManager":"pnpm@12.22.0"}"#)
            ),
            Proven
        );
        // No pin: nothing says which pnpm installs the project.
        for pkg in [
            None,
            Some(r#"{"name":"app"}"#),
            Some(r#"{"packageManager":"yarn@4.5.0"}"#),
            Some("not json"),
        ] {
            assert_eq!(registry_route_pins(pkg, None), Unpinned, "{pkg:?}");
        }
        for (pkg, modules) in [
            // An older pnpm, or a range that reaches one.
            (Some(r#"{"packageManager":"pnpm@11.19.4"}"#), None),
            (Some(r#"{"packageManager":"pnpm@11.10.0"}"#), None),
            (Some(r#"{"packageManager":"pnpm@10.34.6"}"#), None),
            (Some(r#"{"engines":{"pnpm":">=11"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"^11"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"11"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"^11.19.0"}}"#), None),
            // `>11.19` is read as `>=11.19`: never too high a floor.
            (Some(r#"{"engines":{"pnpm":">11.19"}}"#), None),
            (Some(r#"{"engines":{"pnpm":">=11.10 <13"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"11 || 12"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"<13"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"11.0.0 - 12.5.0"}}"#), None),
            // A range this reader cannot follow.
            (Some(r#"{"engines":{"pnpm":"*"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"latest"}}"#), None),
            (Some(r#"{"engines":{"pnpm":">= >=12"}}"#), None),
            (Some(r#"{"engines":{"pnpm":"12 ||"}}"#), None),
            (
                Some(r#"{"devEngines":{"packageManager":{"name":"pnpm"}}}"#),
                None,
            ),
            // Pins that disagree: the install record lags the manifest, or
            // the manifest's own pins differ.
            (
                Some(r#"{"packageManager":"pnpm@12.4.2"}"#),
                Some("packageManager: pnpm@11.15.0\n"),
            ),
            (
                Some(r#"{"packageManager":"pnpm@12.4.2","engines":{"pnpm":"^11.0.0"}}"#),
                None,
            ),
            (None, Some("packageManager: pnpm@11.15.0\n")),
        ] {
            assert_eq!(
                registry_route_pins(pkg, modules),
                NotProven,
                "{pkg:?} {modules:?}"
            );
        }
    }

    /// What pnpm's override match needs: does a dependency's range admit
    /// the patched release? Anything this reader cannot follow is `None`.
    #[test]
    fn range_admits_reads_plain_npm_ranges() {
        for (spec, version, want) in [
            ("1.0.0", "1.0.0", Some(true)),
            ("=1.0.0", "1.0.0", Some(true)),
            ("^1.0.0", "1.4.2", Some(true)),
            ("^1.5.0", "1.4.2", Some(false)),
            ("^0.9.0", "0.9.2", Some(true)),
            ("^0.9.0", "0.10.0", Some(false)),
            ("~1.0.0", "1.0.9", Some(true)),
            ("~1.0.0", "1.1.0", Some(false)),
            ("1.x", "1.9.9", Some(true)),
            ("2", "1.9.9", Some(false)),
            ("*", "3.0.0", Some(true)),
            (">=1.2.0 <2", "1.9.9", Some(true)),
            (">=1.2.0 <2", "2.0.0", Some(false)),
            (">1.2", "1.2.9", Some(false)),
            (">1.2", "1.3.0", Some(true)),
            ("<=1.2", "1.2.9", Some(true)),
            ("^1.0.0 || ^2.0.0", "2.3.1", Some(true)),
            ("^1.0.0 || ^3.0.0", "2.3.1", Some(false)),
            ("1.0.0 - 1.5.0", "1.5.0", Some(true)),
            ("1.0.0 - 1.5", "1.5.9", Some(true)),
            ("1.0.0 - 1.5.0", "1.5.1", Some(false)),
            (">=1 <3 <2", "1.5.0", Some(true)),
            // Not plain npm ranges, or not a plain release.
            ("latest", "1.0.0", None),
            ("", "1.0.0", None),
            ("workspace:*", "1.0.0", None),
            ("catalog:", "1.0.0", None),
            ("npm:other@^1.0.0", "1.0.0", None),
            ("^1.0.0-beta.1", "1.0.0", None),
            ("^1.0.0", "1.0.0-rc.1", None),
            ("^1.0.0", "1.0", None),
            (">=", "1.0.0", None),
        ] {
            assert_eq!(range_admits(spec, version), want, "{spec:?} {version:?}");
        }
    }

    #[test]
    fn override_applies_only_to_semver_ranges() {
        for (spec, want) in [
            ("^1.0.0", Some(true)),
            ("", Some(true)),
            ("*", Some(true)),
            ("v1.4.2", Some(true)),
            ("^2.0.0", Some(false)),
            ("latest", Some(false)),
            ("next-major", Some(false)),
            ("workspace:*", Some(false)),
            ("npm:other@^1.0.0", Some(false)),
            ("link:../leaf", Some(false)),
            ("file:../leaf.tgz", Some(false)),
            ("github:user/leaf", Some(false)),
            ("user/leaf", Some(false)),
            ("https://example.test/leaf.tgz", Some(false)),
            ("catalog:", None),
            ("catalog:default", None),
            ("^1.0.0-beta.1", None),
            // A wildcard range is no tag, however many parts it spells.
            ("x", Some(true)),
            ("X", Some(true)),
            ("x.x", Some(true)),
            ("X.x.x", Some(true)),
            ("*.*", Some(true)),
            ("x.1", None),
            ("x.x.x-beta", None),
            ("1.4.2-rc.1", None),
            ("1.4.2+build", None),
            // A word that is no version is a tag, whatever it starts with.
            ("xenial", Some(false)),
            ("x.beta", Some(false)),
            ("x.x.x.x", Some(false)),
            ("v2-latest", Some(false)),
            ("18-canary", Some(false)),
            ("1-legacy", Some(false)),
            ("1.4-beta", Some(false)),
            ("1.4.2-", Some(false)),
            // npm takes one `v` before three numbers, and any number
            // before a partial version.
            ("vv1.4.2", Some(false)),
            ("vv1.4.2-rc.1", Some(false)),
            ("vv1.4", None),
            ("vvx", Some(true)),
            // Ranges to some npm releases; this reader cannot follow them.
            ("1+build", None),
            ("1*1.4.2", None),
        ] {
            assert_eq!(override_applies(spec, "1.4.2"), want, "{spec:?}");
        }
    }

    /// What real pnpm does with an override keyed `left-pad@1.3.0`, per
    /// specifier of a direct dependency locked at 1.3.0 (pnpm 9.15.9 and
    /// 10.28.0; 8.15.9 on a 6.0 lock agrees): it moves the dependency to
    /// the override's value for each range here and leaves it alone for
    /// each of the others, where a lock rewritten for the override fails
    /// `pnpm install --frozen-lockfile` (#2526). A range must never read
    /// as "left alone": vendored mode refuses on that answer.
    #[test]
    fn override_applies_as_real_pnpm_does() {
        for spec in [
            "1.3.0",
            "^1.3.0",
            "~1.3.0",
            "1.x",
            "1.x.x",
            "1.X",
            "*",
            "x",
            "X",
            "x.x",
            "x.x.x",
            ">=1.0.0",
            ">= 1.0.0",
            ">=1 <2",
            "1.2.0 - 1.3.0",
            "^1.2.0 || ^2.0.0",
            "v1.3.0",
            "=1.3.0",
            "1.3",
            "1",
            "<2",
            " ^1.3.0",
        ] {
            assert_eq!(override_applies(spec, "1.3.0"), Some(true), "{spec:?}");
        }
        for spec in [
            "latest",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            "npm:left-pad@1.3.0",
            "npm:left-pad@^1.3.0",
        ] {
            assert_eq!(override_applies(spec, "1.3.0"), Some(false), "{spec:?}");
        }
        // vue's `v2-latest` tag, locked at 2.7.16 (pnpm 10.28.0): left alone.
        assert_eq!(override_applies("v2-latest", "2.7.16"), Some(false));
        // Ranges pnpm 10.28.0 applies the override to and this reader
        // cannot follow: never "left alone".
        for spec in ["x.1", "1.3.0+build", "x.x.x-beta"] {
            assert_eq!(override_applies(spec, "1.3.0"), None, "{spec:?}");
        }
    }

    #[test]
    fn range_floor_is_the_lowest_version_a_range_admits() {
        for (spec, floor) in [
            ("12.4.2", Some((12, 4))),
            ("^12.4.0", Some((12, 4))),
            ("12", Some((12, 0))),
            (">=12", Some((12, 0))),
            (">12.3.0", Some((12, 3))),
            (">=12.4 <14", Some((12, 4))),
            (">=11 >=12.1", Some((12, 1))),
            ("^12 || ^11.28", Some((11, 28))),
            ("11.5.0 - 12", Some((11, 5))),
            ("<13", Some((0, 0))),
            ("<=12.4.0 >=12", Some((12, 0))),
            ("", None),
            ("*", None),
            (">=", None),
            ("12 - ", None),
            ("12 - x - 13", None),
            (">=12 || nope", None),
        ] {
            assert_eq!(range_floor(spec), floor, "{spec:?}");
        }
    }

    #[test]
    fn any_disagreeing_unparseable_or_missing_pin_keeps_the_scaffold() {
        let modules_9 = Some("packageManager: pnpm@9.15.9\n");
        // A stale install record after an upgrade the pin names.
        assert!(root_only_workspace_breaks_add(
            Some(r#"{"packageManager":"pnpm@11.1.0"}"#),
            modules_9
        )
        .is_none());
        assert!(
            root_only_workspace_breaks_add(Some(r#"{"engines":{"pnpm":">=9"}}"#), modules_9)
                .is_none()
        );
        // Agreeing sources: both named.
        assert_eq!(
            root_only_workspace_breaks_add(Some(r#"{"packageManager":"pnpm@9.15.9"}"#), modules_9)
                .as_deref(),
            Some(
                "pnpm@9.15.9 (node_modules/.modules.yaml), \
                 pnpm@9.15.9 (package.json packageManager)"
            )
        );
        // No pnpm pin at all: unknown, so the scaffold stays.
        for (pkg, modules) in [
            (None, None),
            (Some(r#"{"name":"app"}"#), None),
            (Some(r#"{"packageManager":"yarn@1.22.22"}"#), None),
            (Some("not json"), Some("layoutVersion: 5\n")),
        ] {
            assert!(
                root_only_workspace_breaks_add(pkg, modules).is_none(),
                "{pkg:?}"
            );
        }
    }
}
