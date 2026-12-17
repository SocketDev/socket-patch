//! vlt `vlt-lock.json` hosted rewriter, the byte-for-byte twin of the TS
//! rewriter in Socket's backend.
//!
//! A default-registry node keeps its DepID and has only slot [2] (the
//! patched sha512) and slot [3] (the hosted URL) spliced into its one-line
//! tuple; nothing else in the lock changes. The ledger records entry text
//! (`"<DepID>": <tuple>`, no indent, comma or `\r`), because vlt moves
//! commas and re-lays flags and trailing slots on later saves, so the
//! revert ([`revert_vlt_slots`]) works slot by slot.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Map, Value};

use super::{full_name, DepOverride, FileEdit, RewriteResult, RewriteWarning};
use crate::constants::npm_family::{BUN_LOCKB, VLT_CONFIG, VLT_HIDDEN_LOCK_REL, VLT_LOCK};
use crate::formats::governing_locks::{npm_locks_outside, NpmLockFamily};
use crate::vendor::vlt_lock_text::{
    entry_line_key, entry_text, has_brotli_flag, installs_outside_registry, is_brotli_artifact,
    is_default_registry, is_registry_url_segment, nodes_block, parse_node_line,
    parse_vendored_path, registry_name_version, render_entry_line, render_tuple_with_slots,
    sniff_lock, split_dep_id, split_lines, DepId, DepIdKind, LockSniff, NodeLine, ParsedLock,
    SectionSpan, NODE_FLAG_BROTLI, OTHER_VERSION_REMEDY, REMOVE_BOM_REMEDY, RESAVE_LOCK_REMEDY,
    RESTORE_LOCK_REMEDY,
};

/// The ledger kind of a hosted vlt node splice.
pub const KIND: &str = "redirect_vlt_lock_node";

/// The other npm-family locks present, in the shared precedence order
/// ([`npm_locks_outside`]). `bun_lockb_present` reports a `bun.lockb` on
/// disk, which a caller holding its bytes keeps out of `files`.
fn sibling_locks(files: &BTreeMap<String, String>, bun_lockb_present: bool) -> Vec<&'static str> {
    npm_locks_outside(NpmLockFamily::Vlt, |lock| {
        files.contains_key(lock) || (lock == BUN_LOCKB && bun_lockb_present)
    })
}

/// Does vlt drive hosted confirmation?
/// `vlt-lock.json` must be present, and either vlt's install state (the
/// `node_modules/.vlt-lock.json` sentinel) is too, or no other npm-family
/// lock is (`bun_lockb_present`: see [`sibling_locks`]). Otherwise both
/// locks are rewritten and neither decides alone.
pub fn vlt_drives(files: &BTreeMap<String, String>, bun_lockb_present: bool) -> bool {
    files.contains_key(VLT_LOCK)
        && (files.contains_key(VLT_HIDDEN_LOCK_REL)
            || sibling_locks(files, bun_lockb_present).is_empty())
}

/// `redirect_vlt_lock_unsupported`: what the lock is, and a remedy that
/// works on that lock. A plain `vlt install` is never one (#2889).
fn lock_unsupported(what: &str, remedy: &str) -> RewriteWarning {
    RewriteWarning {
        code: "redirect_vlt_lock_unsupported".into(),
        detail: format!("vlt-lock.json {what}; {remedy}"),
    }
}

/// A lock that passed the lock-level parse, with its nodes section located
/// and its node ids split once.
struct HostedLock<'a> {
    parsed: ParsedLock,
    lines: Vec<&'a str>,
    /// A literal key maps to its only line. Duplicate keys are ambiguous.
    positions: HashMap<&'a str, Option<usize>>,
    index: NodeIndex,
}

/// A default-registry ID and its raw peer or modifier suffix.
struct RegistryNode {
    id: String,
    extra: Option<String>,
}

#[derive(Default)]
struct ReleaseNodes {
    defaults: Vec<RegistryNode>,
    foreign: Vec<String>,
}

/// Keep matching nodes in lock order. Unrequested releases still count
/// toward the warning for old locks using the default registry.
#[derive(Default)]
struct NodeIndex {
    /// Registry nodes by their decoded `name@version` field.
    registry: HashMap<String, ReleaseNodes>,
    /// Git, file and remote nodes by slot [1].
    non_registry: HashMap<String, Vec<(String, DepId)>>,
    legacy_default: bool,
}

impl NodeIndex {
    fn new(parsed: &ParsedLock, requested: &HashSet<(&str, &str)>) -> Self {
        let Some(nodes) = parsed.nodes() else {
            return Self::default();
        };
        let mut index = Self {
            registry: HashMap::with_capacity(requested.len().min(nodes.len())),
            ..Self::default()
        };
        let options = parsed.options();
        for (id, tuple) in nodes {
            let Some(dep_id) = split_dep_id(id) else {
                continue;
            };
            match dep_id.kind {
                DepIdKind::Registry => {
                    if parsed.version != Some(1) && !index.legacy_default {
                        index.legacy_default = is_legacy_default(&dep_id, options);
                    }
                    let Some(key) = dep_id.second.filter(|key| {
                        key.rsplit_once('@')
                            .is_some_and(|pair| requested.contains(&pair))
                    }) else {
                        continue;
                    };
                    let release = index.registry.entry(key).or_default();
                    if is_default_registry(&dep_id.first, options) {
                        release.defaults.push(RegistryNode {
                            id: id.clone(),
                            extra: dep_id.extra,
                        });
                    } else {
                        release.foreign.push(id.clone());
                    }
                }
                DepIdKind::Git | DepIdKind::File | DepIdKind::Remote => {
                    if let Some(name) = tuple.get(1).and_then(Value::as_str) {
                        index
                            .non_registry
                            .entry(name.to_owned())
                            .or_insert_with(|| Vec::with_capacity(1))
                            .push((id.clone(), dep_id));
                    }
                }
                DepIdKind::Workspace => {}
            }
        }
        index
    }

    fn registry(&self, name: &str, version: &str) -> (&[RegistryNode], &[String]) {
        // Check npm's name and version rules once per lookup. Compare the
        // pair as well, since a malformed request can format to the same key.
        let key = [name, "@", version].concat();
        self.registry
            .get(&key)
            .filter(|_| registry_name_version(&key) == Some((name, version)))
            .map(|nodes| (nodes.defaults.as_slice(), nodes.foreign.as_slice()))
            .unwrap_or_default()
    }

    fn non_registry(&self, name: &str) -> impl Iterator<Item = &(String, DepId)> {
        self.non_registry.get(name).into_iter().flatten()
    }
}

fn parse_hosted_lock<'a>(
    text: &'a str,
    requested: &HashSet<(&str, &str)>,
) -> Result<HostedLock<'a>, RewriteWarning> {
    let parsed = match sniff_lock(text) {
        LockSniff::Readable(parsed) => parsed,
        LockSniff::Bom => {
            return Err(lock_unsupported(
                "starts with a UTF-8 BOM, which vlt cannot read",
                REMOVE_BOM_REMEDY,
            ))
        }
        LockSniff::NotJsonObject => {
            return Err(lock_unsupported(
                "is not a JSON object",
                RESTORE_LOCK_REMEDY,
            ))
        }
        LockSniff::UnsupportedVersion(raw) => {
            return Err(lock_unsupported(
                &format!("has lockfileVersion {raw}"),
                OTHER_VERSION_REMEDY,
            ))
        }
    };
    let lines = split_lines(text);
    let nodes = nodes_block(&lines);
    let one_node_per_line = nodes.is_some_and(|span| {
        matches!(span, SectionSpan::Inline { .. })
            || span
                .entry_lines()
                .any(|i| parse_node_line(lines[i]).is_some())
    });
    if !one_node_per_line && parsed.nodes().is_some_and(|n| !n.is_empty()) {
        return Err(lock_unsupported(
            "nodes section is not in vlt's canonical layout",
            RESAVE_LOCK_REMEDY,
        ));
    }
    let entries = nodes.map(SectionSpan::entry_lines).unwrap_or_default();
    let mut positions = HashMap::with_capacity(parsed.nodes().map_or(0, Map::len));
    for i in entries {
        if let Some(key) = entry_line_key(lines[i]) {
            positions
                .entry(key)
                .and_modify(|line| *line = None)
                .or_insert(Some(i));
        }
    }
    let index = NodeIndex::new(&parsed, requested);
    Ok(HostedLock {
        parsed,
        lines,
        positions,
        index,
    })
}

/// The git, remote and local-directory node ids that also install
/// `name@version`, in the lock's key order.
fn outside_instances<'a>(lock: &'a HostedLock, name: &str, version: &str) -> Vec<&'a str> {
    // `non_registry(name)` holds only nodes whose slot [1] is `name`.
    lock.index
        .non_registry(name)
        .filter(|(_, dep)| installs_outside_registry(dep, name, name, version))
        .map(|(id, _)| id.as_str())
        .collect()
}

/// The lock-level warnings that say vlt may discard the lock's pins:
/// neither in-run nor standalone VEX attests a hosted pin of such a lock
/// from the lock alone.
pub const DISCARDING_LOCK_CODES: [&str; 3] = [
    VERSION_MISSING,
    OLD_LOCKFILE_IGNORED,
    SCALAR_REGISTRY_IGNORED,
];

const VERSION_MISSING: &str = "redirect_vlt_lockfile_version_missing";
const OLD_LOCKFILE_IGNORED: &str = "redirect_vlt_old_lockfile_ignored";
const SCALAR_REGISTRY_IGNORED: &str = "redirect_vlt_scalar_registry_ignored";

pub(crate) fn is_legacy_default(id: &DepId, options: Option<&Map<String, Value>>) -> bool {
    id.kind == DepIdKind::Registry
        && (id.first.is_empty() || is_registry_url_segment(&id.first, options))
}

fn declares_modifiers(vlt_config: Option<&str>) -> bool {
    vlt_config.is_some_and(|text| {
        serde_json::from_str::<Value>(crate::formats::text::strip_bom(text))
            .ok()
            .and_then(|v| v.as_object().map(|o| o.contains_key("modifiers")))
            .unwrap_or(false)
    })
}

fn is_scalar_registry_ignored(version: Option<u64>, options: Option<&Map<String, Value>>) -> bool {
    let scalar = options
        .and_then(|o| o.get("registry"))
        .is_some_and(Value::is_string);
    let registries_npm = options
        .and_then(|o| o.get("registries"))
        .and_then(|r| r.get("npm"))
        .is_some_and(Value::is_string);
    scalar && (version != Some(1) || !registries_npm)
}

/// Which of [`DISCARDING_LOCK_CODES`] hold, in that order.
/// `legacy_default` is true only for a lock whose version is not 1 and
/// which contains a node matching [`is_legacy_default`]. Both callers
/// check the version first to avoid probing nodes in version 1 locks.
pub(crate) fn discarding_lock_codes(
    version: Option<u64>,
    options: Option<&Map<String, Value>>,
    legacy_default: bool,
    vlt_config: Option<&str>,
) -> Vec<&'static str> {
    let mut codes = Vec::new();
    if version.is_none() {
        codes.push(VERSION_MISSING);
    }
    if legacy_default && !declares_modifiers(vlt_config) {
        codes.push(OLD_LOCKFILE_IGNORED);
    }
    if is_scalar_registry_ignored(version, options) {
        codes.push(SCALAR_REGISTRY_IGNORED);
    }
    codes
}

/// Why vlt may discard the lock, for one of [`DISCARDING_LOCK_CODES`].
pub(crate) fn discarding_lock_detail(code: &str) -> &'static str {
    match code {
        VERSION_MISSING => {
            "vlt-lock.json has no lockfileVersion; vlt ≥ 1.0.0-rc.15 silently re-resolves it on \
             `vlt install` (and `vlt ci` fails); re-lock with a current vlt"
        }
        OLD_LOCKFILE_IGNORED => {
            "vlt 0.0.0-16 … 0.0.0-24 ignore vlt-lock.json unless vlt.json declares \
             \"modifiers\": {}; upgrade vlt or add \"modifiers\": {} to vlt.json"
        }
        _ => {
            "vlt 1.0.0-rc.7 … rc.29 ignore vlt-lock.json when a scalar `registry` is configured; \
             upgrade vlt to ≥ 1.0.0-rc.30"
        }
    }
}

fn lock_level_warnings(
    lock: &HostedLock,
    files: &BTreeMap<String, String>,
    bun_lockb_present: bool,
) -> Vec<RewriteWarning> {
    let mut warnings: Vec<RewriteWarning> = discarding_lock_codes(
        lock.parsed.version,
        lock.parsed.options(),
        lock.index.legacy_default,
        files.get(VLT_CONFIG).map(String::as_str),
    )
    .into_iter()
    .map(|code| RewriteWarning {
        code: code.into(),
        detail: discarding_lock_detail(code).into(),
    })
    .collect();
    if !vlt_drives(files, bun_lockb_present) {
        let others = sibling_locks(files, bun_lockb_present);
        warnings.push(RewriteWarning {
            code: "redirect_vlt_sibling_lockfiles".into(),
            detail: format!(
                "vlt-lock.json and {} are both present; socket-patch rewrote both — delete the \
                 lock your installs do not use",
                others.join(", ")
            ),
        });
    }
    warnings
}

fn npm_purl(name: &str, version: &str) -> String {
    format!("pkg:npm/{}@{version}", name.replacen('@', "%40", 1))
}

/// A `file` node of socket-patch's vendored vlt shape for `name@version`.
fn has_vendored_node(lock: &HostedLock, name: &str, version: &str) -> bool {
    lock.index.non_registry(name).any(|(_, dep)| {
        dep.kind == DepIdKind::File
            && parse_vendored_path(&dep.first, name).is_some_and(|p| p.version == version)
    })
}

/// The ledger key of an instance: `<name>@<version>`, plus `~` and the raw
/// extra segment for a peer or modifier variant, in either era.
fn ledger_key(name: &str, version: &str, extra: Option<&str>) -> String {
    match extra {
        Some(extra) => format!("{name}@{version}~{extra}"),
        None => format!("{name}@{version}"),
    }
}

fn instance_line<'a>(lock: &HostedLock<'a>, id: &str, name: &str) -> Option<(usize, NodeLine<'a>)> {
    let idx = lock.positions.get(id).copied().flatten()?;
    let line = parse_node_line(lock.lines[idx])?;
    (line.entry.key == id && line.entry.name().as_deref() == Some(name)).then_some((idx, line))
}

/// Every default-registry instance must carry both patched slots in the
/// parsed lock. Checking the spliced line alone would miss shadowed keys.
struct PinCheck<'a> {
    dep: &'a DepOverride,
    name: &'a str,
    brotli: bool,
    instances: &'a [RegistryNode],
    sha512: &'a str,
    splices: Vec<Splice>,
    warning_at: usize,
}

impl<'a> PinCheck<'a> {
    fn first_id(&self) -> &'a str {
        &self.instances[0].id
    }

    fn ids(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.instances.iter().map(|node| node.id.as_str())
    }

    fn matches(&self, nodes: &Map<String, Value>) -> bool {
        self.ids().all(|id| {
            nodes.get(id).and_then(Value::as_array).is_some_and(|t| {
                // A later key spelled with JSON escapes can shadow even a
                // well-formed literal line. Check the effective identity and
                // flags, as well as the artifact, before confirming the pin.
                matches!(t.first().and_then(Value::as_u64), Some(flags @ 0..=7)
                    if (flags & NODE_FLAG_BROTLI != 0) == self.brotli)
                    && t.get(1).and_then(Value::as_str) == Some(self.name)
                    && t.get(2).and_then(Value::as_str) == Some(self.sha512)
                    && t.get(3).and_then(Value::as_str) == Some(self.dep.artifact_url.as_str())
            })
        })
    }
}

fn pin_conflict(dep: &DepOverride, winner: Option<&DepOverride>) -> RewriteWarning {
    // Grant URLs carry credentials. Only show canonical patch IDs.
    let label = |uuid: &str| {
        if crate::patch::path_safety::is_canonical_uuid(uuid) {
            format!(" ({uuid})")
        } else {
            String::new()
        }
    };
    let name = full_name(dep);
    let version = &dep.version;
    let earlier = label(&dep.patch_uuid);
    let detail = match winner {
        Some(winner) => format!(
            "vlt-lock.json can hold only one pin for {name}@{version}. The later patch{} \
             superseded the earlier patch{earlier}",
            label(&winner.patch_uuid),
        ),
        None => format!(
            "vlt-lock.json received conflicting sha512 digests for {name}@{version} \
             under the same patch{earlier}"
        ),
    };
    RewriteWarning {
        code: "redirect_vlt_unsupported_lock_key".into(),
        detail,
    }
}

fn grant_sha512(dep: &DepOverride) -> Option<&str> {
    dep.integrity.sha512.as_deref().filter(|s| !s.is_empty())
}

/// One patch can cover multiple releases with different tarballs.
type ReleaseGrant<'a> = (&'a str, &'a str, &'a str);

fn release_grant<'a>(dep: &'a DepOverride, name: &'a str) -> ReleaseGrant<'a> {
    (&dep.patch_uuid, name, &dep.version)
}

/// A bad digest refuses the entire patch, but retain diagnostics for
/// its other releases. Report the first invalid grant of each release.
fn invalid_grants<'a>(npm: &'a [(&'a DepOverride, String)]) -> HashMap<ReleaseGrant<'a>, usize> {
    let mut invalid = HashMap::new();
    let mut digests = HashMap::new();
    for (index, (dep, name)) in npm.iter().enumerate() {
        let key = release_grant(dep, name);
        if let Some(sha512) = grant_sha512(dep) {
            if *digests.entry(key).or_insert(sha512) == sha512 {
                continue;
            }
        }
        invalid.entry(key).or_insert(index);
    }
    invalid
}

/// Read only the requested tuples from an already sniffed lock with node
/// lines re-rendered. Borrow unescaped node keys and raw values. As in a full
/// parse, the last `nodes` object and the last duplicate key win.
fn parse_nodes_of<'a>(
    text: &str,
    ids: impl IntoIterator<Item = &'a str>,
) -> Option<Map<String, Value>> {
    use std::borrow::Cow;

    use serde_json::value::RawValue;

    #[derive(serde::Deserialize, Eq, Hash, PartialEq)]
    struct NodeKey<'a>(#[serde(borrow)] Cow<'a, str>);

    let lock: HashMap<String, &RawValue> = serde_json::from_str(text).ok()?;
    let nodes: HashMap<NodeKey<'_>, &RawValue> =
        serde_json::from_str(lock.get("nodes")?.get()).ok()?;
    let mut selected = Map::new();
    for id in ids {
        if let Some(raw) = nodes.get(&NodeKey(Cow::Borrowed(id))) {
            selected.insert(id.to_string(), serde_json::from_str(raw.get()).ok()?);
        }
    }
    Some(selected)
}

struct Splice {
    line: usize,
    text: String,
    edit: FileEdit,
}

fn unsupported_key(id: &str) -> RewriteWarning {
    RewriteWarning {
        code: "redirect_vlt_unsupported_lock_key".into(),
        detail: format!(
            "vlt-lock.json entry {id} cannot be rewritten safely; re-save the lock with `vlt \
             install`"
        ),
    }
}

/// Plan all instances against the original lock, including the ones that
/// already match and need confirmation without an edit.
fn plan_dep<'a>(
    lock: &'a HostedLock<'_>,
    dep: &'a DepOverride,
    name: &'a str,
    result: &mut RewriteResult,
    checks: &mut Vec<PinCheck<'a>>,
) {
    let version = dep.version.as_str();

    let (defaults, foreign) = lock.index.registry(name, version);
    if !foreign.is_empty() {
        result.vlt_foreign_uuids.insert(dep.patch_uuid.clone());
        result.warnings.push(RewriteWarning {
            code: "redirect_vlt_custom_registry_skipped".into(),
            detail: format!(
                "hosted mode only redirects packages from vlt's default registry; \
                 {name}@{version} at {} left unchanged (use agent mode)",
                foreign.join(", ")
            ),
        });
    }
    let outside = outside_instances(lock, name, version);
    if !outside.is_empty() {
        result.vlt_foreign_uuids.insert(dep.patch_uuid.clone());
        result.warnings.push(RewriteWarning {
            code: "redirect_vlt_custom_registry_skipped".into(),
            detail: format!(
                "hosted mode only redirects registry packages; {} also install {name} from git, \
                 a remote tarball or a local directory and stay unpatched (use agent mode)",
                outside.join(", ")
            ),
        });
    }
    let Some(sha512) = grant_sha512(dep) else {
        result.warnings.push(RewriteWarning {
            code: "redirect_vlt_missing_sha512".into(),
            detail: format!(
                "hosted artifact for {} has no sha512 integrity; retry later",
                npm_purl(name, version)
            ),
        });
        result.refused_vlt_uuids.insert(dep.patch_uuid.clone());
        return;
    };
    if defaults.is_empty() {
        let warning = if has_vendored_node(lock, name, version) {
            RewriteWarning {
                code: "redirect_vlt_entry_vendored".into(),
                detail: format!(
                    "{name}@{version} is vendored; re-run `socket-patch scan --mode hosted` from \
                     a ledger that owns it, or `socket-patch vendor --revert`"
                ),
            }
        } else if !foreign.is_empty() || !outside.is_empty() {
            // The skip warning above already names the package and the
            // remedy; `vlt install` can't add a default-registry node for
            // it (#1601).
            return;
        } else {
            RewriteWarning {
                code: "redirect_vlt_entry_not_found".into(),
                detail: format!(
                    "vlt-lock.json has no default-registry entry for {name}@{version}; run `vlt \
                     install` first"
                ),
            }
        };
        result.warnings.push(warning);
        return;
    }

    let s2 = serde_json::to_string(sha512).expect("a str serializes to JSON infallibly");
    let s3 = serde_json::to_string(&dep.artifact_url).expect("a str serializes to JSON infallibly");
    // Match vlt's brotli bit to the replacement URL for every peer (#372).
    let brotli = is_brotli_artifact(&dep.artifact_url);
    let mut splices: Vec<Splice> = Vec::new();
    for node in defaults {
        let id = node.id.as_str();
        let Some((idx, line)) = instance_line(lock, id, name) else {
            result.warnings.push(unsupported_key(id));
            result.refused_vlt_uuids.insert(dep.patch_uuid.clone());
            return;
        };
        let elems = &line.entry.elems;
        if elems.len() >= 4
            && elems[2] == s2
            && elems[3] == s3
            && has_brotli_flag(elems[0]) == brotli
        {
            continue;
        }
        let tuple = render_tuple_with_slots(elems, brotli, Some(&s2), Some(&s3));
        let new_text = entry_text(id, &tuple);
        splices.push(Splice {
            line: idx,
            text: render_entry_line(&new_text, line.comma, line.cr),
            edit: FileEdit {
                path: VLT_LOCK.into(),
                kind: KIND.into(),
                action: "rewritten".into(),
                key: Some(ledger_key(name, version, node.extra.as_deref())),
                original: Some(Value::String(line.entry.entry_text())),
                new: Some(Value::String(new_text)),
            },
        });
    }

    // Keep ledger edits in file order even for shadowed keys.
    splices.sort_unstable_by_key(|s| s.line);
    checks.push(PinCheck {
        dep,
        name,
        brotli,
        instances: defaults,
        sha512,
        splices,
        warning_at: result.warnings.len(),
    });
}

/// Discard only requests beaten by a patch that cannot itself be
/// displaced. Even a matching grant may change when the current owner
/// loses on another release and exposes an intervening request.
fn settled_conflicts(
    checks: &[PinCheck<'_>],
    last: &[usize],
    winners: &HashMap<&str, usize>,
    conflicts: &[(usize, usize)],
) -> Vec<(usize, RewriteWarning)> {
    let uuid = |i: usize| checks[i].dep.patch_uuid.as_str();
    let owner = |i: usize| winners[checks[i].first_id()];
    let mut blocked = HashMap::new();
    let mut last_difference = HashMap::new();
    // Conflicts follow reverse request order, like `last`. The first one
    // for each release is the last request with different slots.
    for &(i, _) in conflicts {
        blocked.insert(uuid(i), i);
        last_difference.entry(checks[i].first_id()).or_insert(i);
    }
    // Record one reason each provisional owner depends on an unresolved
    // grant. A matching pair without a disputed pin needs no decision.
    loop {
        let before = blocked.len();
        for &i in last {
            // Losing the current owner can only change a matching pin
            // if it exposes a different grant *after* this one. Otherwise
            // the matching request itself keeps those slots in place.
            if last_difference
                .get(checks[i].first_id())
                .is_some_and(|&j| j > i)
                && blocked.contains_key(uuid(owner(i)))
            {
                blocked.entry(uuid(i)).or_insert(i);
            }
        }
        if blocked.len() == before {
            break;
        }
    }
    let settled: Vec<_> = conflicts
        .iter()
        .filter(|&&(_, winner)| !blocked.contains_key(uuid(winner)))
        .map(|&(i, winner)| (i, pin_conflict(checks[i].dep, Some(checks[winner].dep))))
        .collect();
    if !settled.is_empty() {
        return settled;
    }

    // No settled winner. Follow the reasons to a cycle (for example A
    // beats B on x, B beats A on y). Refuse that cycle together, leaving
    // unrelated earlier requests eligible for the next pass.
    let mut path = Vec::new();
    let mut visited = HashMap::new();
    let mut cursor = uuid(conflicts[0].0);
    let start = loop {
        if let Some(first) = visited.insert(cursor, path.len()) {
            break first;
        }
        let i = blocked[cursor];
        path.push(i);
        cursor = uuid(owner(i));
    };
    path[start..]
        .iter()
        .map(|&i| {
            let dep = checks[i].dep;
            let detail = format!(
                "vlt-lock.json cannot apply all pins for {}@{} because the requested patches \
                 have incompatible priorities across releases",
                full_name(dep),
                dep.version
            );
            (
                i,
                RewriteWarning {
                    code: "redirect_vlt_unsupported_lock_key".into(),
                    detail,
                },
            )
        })
        .collect()
}

/// Only splice the last eligible request for each release. The node IDs
/// of a release are non-empty and in lock order, so the first identifies
/// the whole group. A patch must be eligible on all its releases before
/// it can displace another patch. Validate the rendered slots together,
/// including unchanged pins and keys shadowed in the parsed lock.
fn apply_pins(lock: &HostedLock<'_>, checks: Vec<PinCheck<'_>>, result: &mut RewriteResult) {
    if checks.is_empty() {
        return;
    }
    let render = |winners: &HashMap<&str, usize>| {
        let mut output = None;
        for &index in winners.values() {
            for splice in &checks[index].splices {
                output.get_or_insert_with(|| lock.lines.clone())[splice.line] =
                    splice.text.as_str();
            }
        }
        output.map(|lines| lines.join("\n"))
    };
    let mut last: Vec<_> = (0..checks.len()).rev().collect();
    let mut warnings = Vec::new();
    let (winners, rendered) = loop {
        last.retain(|&i| !result.refused_vlt_uuids.contains(&checks[i].dep.patch_uuid));
        // The remaining checks run newest first. Keep the first eligible pin per release.
        let mut winners = HashMap::with_capacity(last.len().min(lock.index.registry.len()));
        for &i in &last {
            winners.entry(checks[i].first_id()).or_insert(i);
        }
        if winners.is_empty() {
            break (winners, None);
        }
        let rendered = render(&winners);
        // With no edits the parsed lock already has the winning values,
        // including any shadowed keys. A failed reparse must still refuse.
        let updated;
        let nodes = if let Some(text) = &rendered {
            let ids = winners.values().flat_map(|&index| checks[index].ids());
            updated = parse_nodes_of(text, ids);
            updated.as_ref()
        } else {
            lock.parsed.nodes()
        };
        let mut unsupported = Vec::new();
        let mut conflicts = Vec::new();
        let mut losing = HashSet::new();
        for &i in &last {
            let check = &checks[i];
            let index = winners[check.first_id()];
            let winner = &checks[index];
            if !nodes.is_some_and(|n| winner.matches(n)) {
                unsupported.push(i);
            } else if check.sha512 != winner.sha512
                || check.dep.artifact_url != winner.dep.artifact_url
            {
                losing.insert(&check.dep.patch_uuid);
                conflicts.push((i, index));
            }
        }
        // A shadowed or unreadable group cannot choose a winner. Withdraw
        // every affected patch before attributing any supersessions.
        if !unsupported.is_empty() {
            for i in unsupported {
                result
                    .refused_vlt_uuids
                    .insert(checks[i].dep.patch_uuid.clone());
                warnings.push((i, unsupported_key(checks[i].first_id())));
            }
            continue;
        }

        if winners
            .values()
            .any(|&i| losing.contains(&checks[i].dep.patch_uuid))
        {
            for (i, warning) in settled_conflicts(&checks, &last, &winners, &conflicts) {
                result
                    .refused_vlt_uuids
                    .insert(checks[i].dep.patch_uuid.clone());
                warnings.push((i, warning));
            }
            continue;
        }
        for (i, winner) in conflicts {
            result
                .refused_vlt_uuids
                .insert(checks[i].dep.patch_uuid.clone());
            warnings.push((i, pin_conflict(checks[i].dep, Some(checks[winner].dep))));
        }
        for &i in &last {
            let uuid = &checks[i].dep.patch_uuid;
            if !losing.contains(uuid) {
                result.confirmed_vlt_uuids.insert(uuid.clone());
            }
        }
        break (winners, rendered);
    };
    warnings.sort_unstable_by_key(|(i, _)| *i);
    for (i, warning) in warnings.into_iter().rev() {
        result.warnings.insert(checks[i].warning_at, warning);
    }
    // Publish original-to-final edits in winning request order.
    if let Some(rendered) = rendered {
        result.files.insert(VLT_LOCK.into(), rendered);
        for (index, check) in checks.into_iter().enumerate() {
            if winners.get(check.first_id()) == Some(&index) {
                result
                    .edits
                    .extend(check.splices.into_iter().map(|s| s.edit));
            }
        }
    }
}

/// The hosted vlt rewrite: lock-level refusal and advisories, then each
/// npm override's default-registry instances.
pub(super) fn rewrite_vlt_lock(
    files: &BTreeMap<String, String>,
    overrides: &[DepOverride],
    bun_lockb_present: bool,
    result: &mut RewriteResult,
) {
    if !overrides.iter().any(|dep| dep.ecosystem == "npm") {
        return;
    }
    let Some(text) = files.get(VLT_LOCK) else {
        if files.contains_key(VLT_CONFIG) || files.contains_key(VLT_HIDDEN_LOCK_REL) {
            result.warnings.push(RewriteWarning {
                code: "redirect_vlt_no_lockfile".into(),
                detail: "vlt project has no vlt-lock.json; run `vlt install` and commit \
                         vlt-lock.json"
                    .into(),
            });
        }
        return;
    };
    let npm: Vec<_> = overrides
        .iter()
        .filter(|dep| dep.ecosystem == "npm")
        .map(|dep| (dep, full_name(dep)))
        .collect();
    let releases = npm
        .iter()
        .map(|(dep, name)| (name.as_str(), dep.version.as_str()))
        .collect();
    let lock = match parse_hosted_lock(text, &releases) {
        Ok(lock) => lock,
        Err(warning) => {
            result.warnings.push(warning);
            return;
        }
    };
    result
        .warnings
        .extend(lock_level_warnings(&lock, files, bun_lockb_present));

    let invalid = invalid_grants(&npm);
    let mut checks = Vec::new();
    // Plan only the current URL for a patch and release. That avoids
    // repeating a full lock search and its warnings on every refresh.
    // An invalid release instead reports its first invalid grant.
    let mut seen = HashSet::new();
    let requests: Vec<_> = npm
        .iter()
        .enumerate()
        .rev()
        .filter(|(i, (dep, name))| {
            let key = release_grant(dep, name);
            match invalid.get(&key) {
                Some(bad) => bad == i,
                None => seen.insert(key),
            }
        })
        .collect();
    for (_, (dep, name)) in requests.into_iter().rev() {
        if invalid.contains_key(&release_grant(dep, name)) && grant_sha512(dep).is_some() {
            result.refused_vlt_uuids.insert(dep.patch_uuid.clone());
            result.warnings.push(pin_conflict(dep, None));
            continue;
        }
        // Missing digests use plan_dep's existing warning.
        plan_dep(&lock, dep, name, result, &mut checks);
    }
    checks.retain(|check| !result.refused_vlt_uuids.contains(&check.dep.patch_uuid));
    apply_pins(&lock, checks, result);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rewriter's lock-level refusal alone. An absent lock passes.
    fn lock_level_refusal(files: &BTreeMap<String, String>) -> Result<(), RewriteWarning> {
        match files.get(VLT_LOCK) {
            Some(text) => parse_hosted_lock(text, &HashSet::new()).map(|_| ()),
            None => Ok(()),
        }
    }

    const SHA: &str = "sha512-PATCHED==";
    const URL: &str = "https://patch.socket.dev/patch/npm/t/u/left-pad-1.3.0.tgz";
    const REG_SHA: &str = "sha512-REGISTRY==";
    const REG_URL: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";

    fn files(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn dep(name: &str, version: &str, sha512: Option<&str>) -> DepOverride {
        serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "name": name,
            "version": version,
            "token": "t",
            "patchUuid": format!("uuid-{name}"),
            "artifactUrl": URL,
            "integrity": { "sha512": sha512 },
        }))
        .unwrap()
    }

    fn lock_with(node_lines: &[&str]) -> String {
        let mut out =
            String::from("{\n  \"lockfileVersion\": 1,\n  \"options\": {},\n  \"nodes\": {\n");
        for (i, line) in node_lines.iter().enumerate() {
            out.push_str("    ");
            out.push_str(line);
            if i + 1 < node_lines.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  },\n  \"edges\": {}\n}\n");
        out
    }

    fn rewrite(lock: &str, deps: &[DepOverride]) -> RewriteResult {
        let mut result = RewriteResult::default();
        rewrite_vlt_lock(&files(&[(VLT_LOCK, lock)]), deps, false, &mut result);
        result
    }

    fn codes(result: &RewriteResult) -> Vec<&str> {
        result.warnings.iter().map(|w| w.code.as_str()).collect()
    }

    const ID: &str = "~npm~left-pad@1.3.0";

    fn registry_entry() -> String {
        format!("\"{ID}\": [0,\"left-pad\",\"{REG_SHA}\",\"{REG_URL}\"]")
    }

    #[test]
    fn vlt_drives_needs_the_lock_and_the_sentinel_or_no_sibling() {
        let sentinel = (VLT_HIDDEN_LOCK_REL, "");
        let lock = (VLT_LOCK, "{}");
        assert!(!vlt_drives(&files(&[]), false));
        assert!(!vlt_drives(&files(&[sentinel, (VLT_CONFIG, "{}")]), false));
        assert!(vlt_drives(&files(&[lock]), false));
        assert!(vlt_drives(&files(&[lock, (VLT_CONFIG, "{}")]), false));
        for sibling in npm_locks_outside(NpmLockFamily::Vlt, |_| true) {
            let other = (sibling, "x");
            assert!(!vlt_drives(&files(&[lock, other]), false), "{sibling}");
            assert!(
                vlt_drives(&files(&[lock, other, sentinel]), false),
                "{sibling}"
            );
        }
        assert!(!vlt_drives(
            &files(&[lock, ("package-lock.json", "x"), ("bun.lockb", "x")]),
            false
        ));
        assert!(vlt_drives(
            &files(&[lock, ("packages/a/package-lock.json", "x")]),
            false
        ));
    }

    #[test]
    fn a_bun_lockb_on_disk_is_a_sibling_outside_files() {
        let lock = (VLT_LOCK, "{}");
        assert!(!vlt_drives(&files(&[lock]), true));
        assert!(vlt_drives(&files(&[lock, (VLT_HIDDEN_LOCK_REL, "")]), true));
        assert!(!vlt_drives(&files(&[]), true));

        let text = lock_with(&[&registry_entry()]);
        let deps = [dep("left-pad", "1.3.0", Some(SHA))];
        let mut result = RewriteResult::default();
        rewrite_vlt_lock(&files(&[(VLT_LOCK, &text)]), &deps, true, &mut result);
        assert_eq!(codes(&result), ["redirect_vlt_sibling_lockfiles"]);
        assert!(result.warnings[0].detail.contains("and bun.lockb are both"));
        assert!(result.confirmed_vlt_uuids.contains("uuid-left-pad"));
    }

    #[test]
    fn an_unrequested_release_still_triggers_the_legacy_warning() {
        let lock = "{\n  \"lockfileVersion\": 0,\n  \"nodes\": {\n    \"··other@1.0.0\": [0,\"other\"]\n  }\n}\n";
        let hosted = parse_hosted_lock(lock, &HashSet::new()).unwrap();
        assert!(hosted.index.registry.is_empty());
        let warnings = lock_level_warnings(&hosted, &files(&[(VLT_LOCK, lock)]), false);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, OLD_LOCKFILE_IGNORED);
    }

    #[test]
    fn old_lockfile_ignored_counts_only_empty_and_registry_url_segments() {
        let r = "https://registry.example.com/";
        let v0 = |options: &str, id: &str| {
            format!(
                "{{\n  \"lockfileVersion\": 0,\n  \"options\": {options},\n  \"nodes\": {{\n    \"{id}\": [0,\"left-pad\",\"{REG_SHA}\"]\n  }},\n  \"edges\": {{}}\n}}\n"
            )
        };
        let old_lockfile = |lock: &str| {
            codes(&rewrite(lock, &[dep("left-pad", "1.3.0", Some(SHA))]))
                .contains(&"redirect_vlt_old_lockfile_ignored")
        };
        assert!(old_lockfile(&v0("{}", "··left-pad@1.3.0")));
        // An unrequested release can still cause vlt to ignore the whole lock.
        assert!(old_lockfile(&v0("{}", "··left-pad@1.2.0")));
        let url_segment = format!(
            "·{}·left-pad@1.3.0",
            r.replace(':', "%3A").replace('/', "§")
        );
        assert!(old_lockfile(&v0(
            &format!("{{\"registry\": \"{r}\"}}"),
            &url_segment
        )));
        assert!(!old_lockfile(&v0("{}", "·npm·left-pad@1.3.0")));
        assert!(!old_lockfile(&v0(
            "{\"default-registry-alias\": \"corp\"}",
            "·corp·left-pad@1.3.0"
        )));
        assert!(!old_lockfile(&v0(
            &format!("{{\"registry\": \"{r}\", \"registries\": {{\"acme\": \"{r}\"}}}}"),
            "·acme·left-pad@1.3.0"
        )));
    }

    /// `vlt.json`'s `modifiers` probe reads past exactly one leading BOM
    /// (`formats::text::strip_bom`): a second one is content, so the file
    /// is not JSON and declares nothing.
    #[test]
    fn modifiers_probe_reads_past_one_vlt_json_bom_only() {
        let lock = "{\n  \"lockfileVersion\": 0,\n  \"options\": {},\n  \"nodes\": {\n    \"··left-pad@1.3.0\": [0,\"left-pad\",\"sha512-REGISTRY==\"]\n  },\n  \"edges\": {}\n}\n";
        let old_lockfile = |config: &str| {
            let mut result = RewriteResult::default();
            rewrite_vlt_lock(
                &files(&[(VLT_LOCK, lock), (VLT_CONFIG, config)]),
                &[dep("left-pad", "1.3.0", Some(SHA))],
                false,
                &mut result,
            );
            codes(&result).contains(&"redirect_vlt_old_lockfile_ignored")
        };
        assert!(!old_lockfile("{\"modifiers\": {}}"));
        assert!(!old_lockfile("\u{feff}{\"modifiers\": {}}"));
        assert!(old_lockfile("\u{feff}\u{feff}{\"modifiers\": {}}"));
        assert!(old_lockfile("{}"));
    }

    #[test]
    fn ledger_keys_carry_the_raw_extra_after_a_tilde() {
        let lock = lock_with(&[
            &format!("\"·npm·left-pad@1.3.0·%E1%B9%97%3A3\": [0,\"left-pad\",\"{REG_SHA}\"]"),
            &format!("\"~npm~left-pad@1.3.0~_croot_s_g_s#x\": [0,\"left-pad\",\"{REG_SHA}\"]"),
            &format!("\"~npm~left-pad@1.3.0~peer.2\": [0,\"left-pad\",\"{REG_SHA}\"]"),
            &format!("\"{ID}\": [0,\"left-pad\",\"{REG_SHA}\"]"),
        ]);
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        let keys: Vec<&str> = result
            .edits
            .iter()
            .map(|e| e.key.as_deref().unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "left-pad@1.3.0~%E1%B9%97%3A3",
                "left-pad@1.3.0~_croot_s_g_s#x",
                "left-pad@1.3.0~peer.2",
                "left-pad@1.3.0",
            ]
        );
        assert!(result.confirmed_vlt_uuids.contains("uuid-left-pad"));
    }

    /// The index answers every per-override question exactly as a scan
    /// of every node does: same ids, same key order, same eras.
    #[test]
    fn the_node_index_matches_a_scan_of_every_node() {
        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        let lock = format!(
            "{{\n  \"lockfileVersion\": 1,\n  \"options\": {{\"registries\": {{\"corp\": \"https://corp.example/\"}}}},\n  \"nodes\": {{\n{}\n  }}\n}}\n",
            [
                format!("\"~corp~left-pad@1.3.0\": [0,\"left-pad\",\"{REG_SHA}\"]"),
                format!("\"{ID}~peer.1\": [0,\"left-pad\",\"{REG_SHA}\"]"),
                format!("\"·npm·left-pad@1.3.0\": [0,\"left-pad\",\"{REG_SHA}\"]"),
                format!("\"~npm~ms@2.1.3\": [0,\"ms\",\"{REG_SHA}\"]"),
                format!("\"{ID}\": [0,\"left-pad\",\"{REG_SHA}\"]"),
                format!("\"~npm~left-pad@1.2.0\": [0,\"left-pad\",\"{REG_SHA}\"]"),
                "\"git~github:a+b~abc\": [0,\"left-pad\"]".into(),
                "\"remote~https_c++x.example+left-pad-1.3.0.tgz\": [0,\"left-pad\"]".into(),
                "\"remote~https_c++x.example+left-pad-1.2.0.tgz\": [0,\"left-pad\"]".into(),
                "\"file~packages+lp\": [0,\"left-pad\"]".into(),
                "\"file~packages+other\": [0,\"ms\"]".into(),
                format!("\"file~.socket+vendor+npm+{uuid}+left-pad-1.3.0+node__modules+left-pad\": [0,\"left-pad\"]"),
                format!("\"file~.socket+vendor+npm+{uuid}+ms-2.1.3+node__modules+ms\": [0,\"ms\"]"),
                "\"workspace~left-pad\": [0,\"left-pad\"]".into(),
                "\"~npm~unrequested@1.0.0\": [0,\"unrequested\"]".into(),
                "\"~npm~@scope+pkg@1.0.0\": [0,\"@scope/pkg\"]".into(),
                "\"~npm~ms@1\": [0,\"ms\"]".into(),
                "\"~npm~.bad@1.0.0\": [0,\".bad\"]".into(),
                "\"not-a-dep-id\": [0,\"left-pad\"]".into(),
            ]
            .map(|line| format!("    {line}"))
            .join(",\n")
        );
        let requested = [
            ("left-pad", "1.3.0"),
            ("left-pad", "1.2.0"),
            ("ms", "2.1.3"),
            ("absent", "1.0.0"),
            ("@scope/pkg", "1.0.0"),
            ("", "scope/pkg@1.0.0"),
            ("ms", "1"),
            (".bad", "1.0.0"),
        ];
        let hosted = parse_hosted_lock(&lock, &HashSet::from(requested)).unwrap();
        let nodes = hosted.parsed.nodes().unwrap();
        let options = hosted.parsed.options();
        let scan = |name: &str, version: &str| {
            let mut defaults = Vec::new();
            let mut foreign = Vec::new();
            let mut outside = Vec::new();
            let mut vendored = false;
            for (id, tuple) in nodes {
                let Some(dep_id) = split_dep_id(id) else {
                    continue;
                };
                let slot1 = tuple.get(1).and_then(Value::as_str).unwrap_or_default();
                if dep_id.registry_identity() == Some((name, version)) {
                    if is_default_registry(&dep_id.first, options) {
                        defaults.push(id.as_str());
                    } else {
                        foreign.push(id.as_str());
                    }
                }
                if installs_outside_registry(&dep_id, slot1, name, version) {
                    outside.push(id.as_str());
                }
                vendored |= dep_id.kind == DepIdKind::File
                    && slot1 == name
                    && parse_vendored_path(&dep_id.first, name)
                        .is_some_and(|p| p.version == version);
            }
            (defaults, foreign, outside, vendored)
        };
        let indexed = |name: &str, version: &str| {
            let (defaults, foreign) = hosted.index.registry(name, version);
            let outside = outside_instances(&hosted, name, version);
            (
                defaults
                    .iter()
                    .map(|node| node.id.as_str())
                    .collect::<Vec<_>>(),
                foreign.iter().map(String::as_str).collect::<Vec<_>>(),
                outside,
                has_vendored_node(&hosted, name, version),
            )
        };
        for (name, version) in requested {
            assert_eq!(
                indexed(name, version),
                scan(name, version),
                "{name}@{version}"
            );
        }
        let (defaults, foreign, outside, vendored) = indexed("left-pad", "1.3.0");
        assert_eq!(
            defaults,
            [format!("{ID}~peer.1").as_str(), "·npm·left-pad@1.3.0", ID]
        );
        assert_eq!(foreign, ["~corp~left-pad@1.3.0"]);
        assert_eq!(outside.len(), 3, "{outside:?}");
        assert!(vendored);
        assert_eq!(indexed("@scope/pkg", "1.0.0").0.len(), 1);
        assert!(!hosted.index.registry.contains_key("unrequested@1.0.0"));
    }

    /// The gate's skipping parse reads exactly the nodes a full
    /// `serde_json::Value` parse would, and refuses what it refuses.
    #[test]
    fn the_gate_parse_matches_a_full_value_parse() {
        let ids = ["a", "b"];
        let full = |text: &str| -> Option<Map<String, Value>> {
            let json: Value = serde_json::from_str(text).ok()?;
            let nodes = json.get("nodes")?.as_object()?;
            Some(
                nodes
                    .iter()
                    .filter(|(id, _)| ids.contains(&id.as_str()))
                    .map(|(id, tuple)| (id.clone(), tuple.clone()))
                    .collect(),
            )
        };
        for text in [
            r#"{"nodes": {"a": [0, "a", "s", "u"], "c": [0, "c"], "b": 1}}"#,
            r#"{"lockfileVersion": 1, "options": {"x": [1.5, -2, null, true, {"y": "z"}]}, "nodes": {"a": [0, "a"]}, "edges": {"e": "f"}}"#,
            r#"{"nodes": {"a": [0, "old"]}, "nodes": {"a": [0, "new"]}}"#,
            r#"{"nodes": {"a": [0, "first"], "a": [0, "last"]}}"#,
            r#"{"nodes": {"a": [0, "first"], "\u0061": [0, "last"]}}"#,
            r#"{"nodes": {"\u0062": [0, "first"], "b": [0, "last"]}}"#,
            r#"{"nodes": {"\u0061": 1, "\u0062": 2, "\u0063": 3}}"#,
            r#"{"nodes": {"a": [0, "a"]}, "nodes": []}"#,
            r#"{"nodes": [], "nodes": {"b": [0, "b"]}}"#,
            r#"{"nodes": {"a": [0, "a"]}}"#,
            r#"{"nodes": "x"}"#,
            r#"{"nodes": null}"#,
            r#"{"nodes": 7}"#,
            r#"{"nodes": -7.5}"#,
            r#"{"nodes": false}"#,
            r#"{"other": {}}"#,
            r#"{}"#,
            "  {\"nodes\": {}}\r\n",
            r#"{"nodes": {"a": [0, "a"]}, "edges": {"e": }}"#,
            r#"{"nodes": {"a": [0, "a"]}} trailing"#,
            r#"{"nodes": {"a": [0, "a"],}}"#,
            r#"{"nodes": {"a": [0, "a"]}, "x": "\q"}"#,
            r#"{"nodes": {"a": [0, "a"]}"#,
            r#"[{"nodes": {}}]"#,
            r#""nodes""#,
            "",
        ] {
            assert_eq!(parse_nodes_of(text, ids), full(text), "{text}");
        }
    }

    #[test]
    fn residual_gate_refuses_when_the_parsed_node_is_not_the_spliced_line() {
        let entry = format!("    \"{ID}\": [0,\"left-pad\",\"{REG_SHA}\"]");
        let lock = format!(
            "{{\n  \"lockfileVersion\": 1,\n  \"nodes\": {{\n{entry}\n  }},\n  \"nodes\": {{\n{entry}\n  }}\n}}\n"
        );
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
        assert!(result.files.is_empty() && result.edits.is_empty());
        assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.confirmed_vlt_uuids.is_empty());
    }

    #[test]
    fn a_malformed_duplicate_still_makes_the_node_ambiguous() {
        let malformed = format!(r#""{ID}": [0,"left-pad",false]"#);
        let entry = registry_entry();
        let (entry, malformed) = (entry.as_str(), malformed.as_str());
        for lines in [
            vec![malformed, entry],
            vec![entry, malformed],
            vec![entry, malformed, entry],
        ] {
            let result = rewrite(&lock_with(&lines), &[dep("left-pad", "1.3.0", Some(SHA))]);
            assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
            assert!(result.files.is_empty() && result.edits.is_empty());
            assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        }
    }

    #[test]
    fn brotli_pins_use_the_url_path_and_preserve_other_peer_flags() {
        let peer = format!("{ID}~peer.2");
        let lock = lock_with(&[&registry_entry(), &format!(r#""{peer}": [2,"left-pad"]"#)]);
        let mut request = dep("left-pad", "1.3.0", Some(SHA));
        request.artifact_url = "https://example.test/copy.tar.br?name=copy.tgz#download".into();
        let deps = [request];
        let result = rewrite(&lock, &deps);
        let written = &result.files[VLT_LOCK];
        let parsed: Value = serde_json::from_str(written).unwrap();
        let nodes = &parsed["nodes"];
        assert_eq!(nodes[ID][0], 4);
        assert_eq!(nodes[peer.as_str()][0], 6);
        assert_eq!(nodes[peer.as_str()][3], deps[0].artifact_url);

        let rerun = rewrite(written, &deps);
        assert!(rerun.edits.is_empty() && rerun.files.is_empty());
        assert!(rerun.confirmed_vlt_uuids.contains("uuid-left-pad"));
    }

    #[test]
    fn peer_edits_keep_file_order_and_skip_an_already_pinned_instance() {
        let lock = lock_with(&[
            &format!(r#""{ID}~peer.2": [0,"left-pad"]"#),
            &format!(r#""{ID}": [0,"left-pad","{SHA}","{URL}"]"#),
            &format!(r#""{ID}~peer.1": [0,"left-pad"]"#),
        ])
        .replace('\n', "\r\n");
        let deps = [dep("left-pad", "1.3.0", Some(SHA))];
        let result = rewrite(&lock, &deps);
        assert!(result.warnings.is_empty());
        let keys: Vec<_> = result
            .edits
            .iter()
            .map(|edit| edit.key.as_deref().unwrap())
            .collect();
        assert_eq!(keys, ["left-pad@1.3.0~peer.2", "left-pad@1.3.0~peer.1"]);
        let rewritten = &result.files[VLT_LOCK];
        assert_eq!(
            rewritten.matches("\r\n").count(),
            lock.matches("\r\n").count()
        );
        let rerun = rewrite(rewritten, &deps);
        assert!(rerun.files.is_empty() && rerun.edits.is_empty());
        assert!(rerun.confirmed_vlt_uuids.contains("uuid-left-pad"));
    }

    #[test]
    fn a_shadowed_key_refuses_only_its_own_pins_and_preserves_warning_order() {
        let lock = lock_with(&[
            &registry_entry(),
            r#""~npm~ms@2.1.3": [0,"ms"]"#,
            r#""~npm~left\u002dpad@1.3.0": [0,"left-pad"]"#,
        ]);
        let result = rewrite(
            &lock,
            &[
                dep("first", "1", None),
                dep("left-pad", "1.3.0", Some(SHA)),
                dep("ms", "2.1.3", Some(SHA)),
                dep("last", "1", Some(SHA)),
            ],
        );
        assert_eq!(
            codes(&result),
            [
                "redirect_vlt_missing_sha512",
                "redirect_vlt_unsupported_lock_key",
                "redirect_vlt_entry_not_found",
            ]
        );
        assert_eq!(result.edits.len(), 1);
        assert!(result.files[VLT_LOCK].contains(&registry_entry()));
        assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        assert!(!result.confirmed_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.confirmed_vlt_uuids.contains("uuid-ms"));
    }

    #[test]
    fn an_effective_vlt_pin_must_match_the_package_and_flags() {
        let deps = [dep("left-pad", "1.3.0", Some(SHA))];
        let pinned = format!(r#""{ID}": [0,"left-pad","{SHA}","{URL}"]"#);
        for first in [registry_entry(), pinned] {
            for damaged in [
                r#"false,"left-pad""#,
                r#"8,"left-pad""#,
                r#"4,"left-pad""#,
                r#"0,"other""#,
                "0,null",
            ] {
                let shadow = format!(r#""~npm~left\u002dpad@1.3.0": [{damaged},"{SHA}","{URL}"]"#);
                let result = rewrite(&lock_with(&[&first, &shadow]), &deps);
                assert_eq!(
                    codes(&result),
                    ["redirect_vlt_unsupported_lock_key"],
                    "{damaged}"
                );
                assert!(result.files.is_empty() && result.edits.is_empty());
                assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
                assert!(result.confirmed_vlt_uuids.is_empty());
            }
        }
        // JSON string escapes and valid optional/dev flags do not change
        // the requested package or its compression format.
        let valid = lock_with(&[
            &format!(r#""{ID}": [0,"left-pad","{SHA}","{URL}"]"#),
            &format!(r#""~npm~left\u002dpad@1.3.0": [3,"left\u002dpad","{SHA}","{URL}"]"#),
        ]);
        let result = rewrite(&valid, &deps);
        assert!(result.confirmed_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.warnings.is_empty() && result.files.is_empty() && result.edits.is_empty());
    }

    #[test]
    fn a_rescan_checks_unchanged_pins_in_the_parsed_lock() {
        let lock = lock_with(&[
            &format!(r#""{ID}": [0,"left-pad","{SHA}","{URL}"]"#),
            &format!(r#""~npm~ms@2.1.3": [0,"ms","{SHA}","{URL}"]"#),
            r#""~npm~left\u002dpad@1.3.0": [0,"left-pad"]"#,
        ]);
        let result = rewrite(
            &lock,
            &[
                dep("left-pad", "1.3.0", Some(SHA)),
                dep("ms", "2.1.3", Some(SHA)),
            ],
        );
        assert!(result.files.is_empty() && result.edits.is_empty());
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
        assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.confirmed_vlt_uuids.contains("uuid-ms"));
    }

    #[test]
    fn competing_pins_record_only_the_final_edit_and_confirm_its_slots() {
        const FIRST: &str = "11111111-1111-4111-8111-111111111111";
        const SECOND: &str = "22222222-2222-4222-8222-222222222222";
        let lock = lock_with(&[
            &registry_entry(),
            &format!(r#""~npm~ms@2.1.3": [0,"ms","{SHA}","{URL}"]"#),
        ]);
        let mut first = dep("left-pad", "1.3.0", Some(SHA));
        first.patch_uuid = FIRST.into();
        let unchanged = dep("ms", "2.1.3", Some(SHA));
        let mut second = dep("left-pad", "1.3.0", Some("sha512-NEXT"));
        second.patch_uuid = SECOND.into();
        let result = rewrite(
            &lock,
            &[first, unchanged, dep("missing", "1", None), second],
        );
        assert_eq!(
            codes(&result),
            [
                "redirect_vlt_unsupported_lock_key",
                "redirect_vlt_missing_sha512"
            ]
        );
        assert_eq!(
            result.warnings[0].detail,
            "vlt-lock.json can hold only one pin for left-pad@1.3.0. The later patch \
             (22222222-2222-4222-8222-222222222222) superseded the earlier patch \
             (11111111-1111-4111-8111-111111111111)"
        );
        assert_eq!(result.edits.len(), 1);
        assert_eq!(
            result.edits[0].original,
            Some(Value::String(registry_entry()))
        );
        assert!(result.files[VLT_LOCK].contains("sha512-NEXT"));
        assert!(!result.confirmed_vlt_uuids.contains(FIRST));
        assert!(result.refused_vlt_uuids.contains(FIRST));
        assert!(result.confirmed_vlt_uuids.contains(SECOND));
        assert!(result.confirmed_vlt_uuids.contains("uuid-ms"));
    }

    #[test]
    fn repeated_grants_decide_each_patch_by_its_last_requested_pin() {
        const A: &str = "11111111-1111-4111-8111-111111111111";
        const B: &str = "22222222-2222-4222-8222-222222222222";
        let lock = lock_with(&[&registry_entry()]);
        let files = files(&[(VLT_LOCK, &lock)]);
        let grant = |uuid: &str, url: &str, sha: &str| {
            let mut pin = dep("left-pad", "1.3.0", Some(sha));
            pin.patch_uuid = uuid.into();
            pin.artifact_url = url.into();
            pin
        };
        let first = grant(A, URL, SHA);
        let updated = grant(A, &URL.replace("/t/", "/rotated/"), SHA);
        let other = grant(B, URL, "sha512-NEXT");
        for (grants, loser) in [
            (vec![first.clone(), updated.clone()], None),
            (vec![first.clone(), other, updated.clone()], Some(B)),
            // B pins the slots A first requested, but A changed its request.
            (vec![first, updated, grant(B, URL, SHA)], Some(A)),
        ] {
            let result = crate::patch::redirect::rewrite_registry_redirect(&files, &grants);
            let winner = grants.last().unwrap();
            assert_eq!(result.edits.len(), 1);
            assert_eq!(
                result.edits[0].original,
                Some(Value::String(registry_entry()))
            );
            assert!(result.files[VLT_LOCK].contains(&winner.artifact_url));
            let again = crate::patch::redirect::rewrite_registry_redirect(&result.files, &grants);
            assert!(again.files.is_empty() && again.edits.is_empty());
            assert_eq!(again.confirmed_vlt_uuids, result.confirmed_vlt_uuids);
            assert_eq!(again.refused_vlt_uuids, result.refused_vlt_uuids);
            assert_eq!(codes(&again), codes(&result));
            assert_eq!(
                result.confirmed_vlt_uuids,
                [winner.patch_uuid.clone()].into()
            );
            assert_eq!(
                result.refused_vlt_uuids,
                loser.into_iter().map(str::to_string).collect()
            );
            assert_eq!(result.warnings.len(), usize::from(loser.is_some()));
            if let Some(loser) = loser {
                assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
                assert!(result.warnings[0].detail.ends_with(&format!("({loser})")));
            }
        }
    }

    #[test]
    fn a_later_url_supersedes_even_an_unchanged_pin() {
        let lock = lock_with(&[&format!(r#""{ID}": [0,"left-pad","{SHA}","{URL}"]"#)]);
        let first = dep("left-pad", "1.3.0", Some(SHA));
        let mut second = first.clone();
        second.patch_uuid = "second".into();
        second.artifact_url = URL.replace("/u/", "/secret-grant/second/");
        let result = crate::patch::redirect::rewrite_registry_redirect(
            &files(&[(VLT_LOCK, &lock)]),
            &[first, second],
        );
        assert!(result.vlt_drives);
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
        assert_eq!(
            result.warnings[0].detail,
            "vlt-lock.json can hold only one pin for left-pad@1.3.0. The later patch \
             superseded the earlier patch"
        );
        assert_eq!(result.edits.len(), 1);
        assert!(result.files[VLT_LOCK].contains("/second/"));
        assert!(!result.confirmed_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.confirmed_vlt_uuids.contains("second"));
    }

    #[test]
    fn refreshed_grants_report_missing_entries_once_in_last_request_order() {
        let first = dep("left-pad", "1.3.0", Some(SHA));
        let other = dep("ms", "2.1.3", Some(SHA));
        let mut rotated = first.clone();
        rotated.artifact_url = first.artifact_url.replace("/t/", "/rotated/");
        let result = rewrite(&lock_with(&[]), &[first, other, rotated]);
        assert_eq!(codes(&result), ["redirect_vlt_entry_not_found"; 2]);
        assert!(result.warnings[0].detail.contains("ms@2.1.3"));
        assert!(result.warnings[1].detail.contains("left-pad@1.3.0"));
        assert!(result.edits.is_empty());
        assert!(result.confirmed_vlt_uuids.is_empty());
    }

    #[test]
    fn rotating_a_grant_keeps_the_same_patch_confirmed() {
        let lock = lock_with(&[&registry_entry()]);
        let mut first = dep("left-pad", "1.3.0", Some(SHA));
        first.patch_uuid = "11111111-1111-4111-8111-111111111111".into();
        first.artifact_url = URL.replace("/u/", &format!("/{}/", first.patch_uuid));
        let mut rotated = first.clone();
        rotated.token = "rotated".into();
        rotated.artifact_url = first.artifact_url.replace("/t/", "/rotated/");
        let grants = [first, rotated.clone()];
        let result = rewrite(&lock, &grants);
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        assert!(result.refused_vlt_uuids.is_empty());
        assert!(result.confirmed_vlt_uuids.contains(&rotated.patch_uuid));
        assert_eq!(result.edits.len(), 1);
        assert_eq!(
            result.edits[0].original,
            Some(Value::String(registry_entry()))
        );
        assert!(result.files[VLT_LOCK].contains(&rotated.artifact_url));
        let again = rewrite(&result.files[VLT_LOCK], &grants);
        assert!(again.files.is_empty() && again.edits.is_empty());
        assert_eq!(again.confirmed_vlt_uuids, result.confirmed_vlt_uuids);
        assert!(again.warnings.is_empty());
    }

    #[test]
    fn a_refused_vlt_uuid_cannot_also_be_confirmed() {
        let lock = lock_with(&[&registry_entry()]);
        let valid = dep("left-pad", "1.3.0", Some(SHA));
        for digest in [None, Some(""), Some("sha512-CONFLICT")] {
            let other = dep("left-pad", "1.3.0", digest);
            for pair in [[valid.clone(), other.clone()], [other, valid.clone()]] {
                let result = rewrite(&lock, &pair);
                if digest == Some("sha512-CONFLICT") {
                    assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
                    assert!(result.warnings[0].detail.contains("conflicting sha512"));
                } else {
                    assert_eq!(codes(&result), ["redirect_vlt_missing_sha512"]);
                }
                assert!(result.refused_vlt_uuids.contains(&valid.patch_uuid));
                assert!(result.confirmed_vlt_uuids.is_empty());
                assert!(result.files.is_empty() && result.edits.is_empty());
            }
        }
    }

    #[test]
    fn a_third_grant_cannot_clear_a_digest_conflict() {
        let lock = lock_with(&[&registry_entry()]);
        for digests in [
            [SHA, "sha512-OTHER", SHA],
            ["sha512-OTHER", SHA, SHA],
            [SHA, SHA, "sha512-OTHER"],
            [SHA, "sha512-OTHER", "sha512-THIRD"],
        ] {
            let [first, second, third] = digests.map(|sha| dep("left-pad", "1.3.0", Some(sha)));
            let result = rewrite(
                &lock,
                &[
                    dep("before", "1", None),
                    first,
                    second,
                    third,
                    dep("after", "1", Some(SHA)),
                ],
            );
            assert_eq!(
                codes(&result),
                [
                    "redirect_vlt_missing_sha512",
                    "redirect_vlt_unsupported_lock_key",
                    "redirect_vlt_entry_not_found",
                ]
            );
            assert!(result.warnings[1].detail.contains("conflicting sha512"));
            assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
            assert!(result.confirmed_vlt_uuids.is_empty());
            assert!(result.files.is_empty() && result.edits.is_empty());
        }
    }

    #[test]
    fn invalid_grants_do_not_displace_an_independent_pin_or_pollute_its_edits() {
        let lock = lock_with(&[&registry_entry(), r#""~npm~ms@2.1.3": [0,"ms"]"#]);
        let mut winner = dep("left-pad", "1.3.0", Some("sha512-WINNER"));
        winner.patch_uuid = "winner".into();
        winner.artifact_url = URL.replace("/t/", "/winner/");
        let independent = dep("ms", "2.1.3", Some(SHA));
        let expected = rewrite(&lock, &[winner.clone(), independent.clone()]);
        let invalid = dep("left-pad", "1.3.0", Some(SHA));
        for digest in [None, Some(""), Some("sha512-CONFLICT")] {
            let other = dep("left-pad", "1.3.0", digest);
            for pair in [[invalid.clone(), other.clone()], [other, invalid.clone()]] {
                let [first, second] = pair;
                let result = rewrite(
                    &lock,
                    &[
                        first,
                        winner.clone(),
                        independent.clone(),
                        second,
                        invalid.clone(),
                    ],
                );
                assert_eq!(result.files, expected.files);
                assert_eq!(result.edits, expected.edits);
                assert_eq!(result.confirmed_vlt_uuids, expected.confirmed_vlt_uuids);
                assert_eq!(
                    result.refused_vlt_uuids,
                    [invalid.patch_uuid.clone()].into()
                );
                assert_eq!(result.warnings.len(), 1);
                assert!(!result.warnings[0].detail.contains("superseded"));
            }
        }
    }

    #[test]
    fn one_uuid_can_cover_distinct_releases_with_their_own_digests() {
        let lock = lock_with(&[&registry_entry(), r#""~npm~ms@2.1.3": [0,"ms"]"#]);
        let first = dep("left-pad", "1.3.0", Some(SHA));
        let mut second = dep("ms", "2.1.3", Some("sha512-MS"));
        second.patch_uuid.clone_from(&first.patch_uuid);
        second.artifact_url = URL.replace("left-pad-1.3.0", "ms-2.1.3");
        let grants = [first, second];
        let result = rewrite(&lock, &grants);
        assert!(result.warnings.is_empty() && result.refused_vlt_uuids.is_empty());
        assert_eq!(
            result.confirmed_vlt_uuids,
            ["uuid-left-pad".to_string()].into()
        );
        assert_eq!(result.edits.len(), 2);
        let again = rewrite(&result.files[VLT_LOCK], &grants);
        assert!(again.files.is_empty() && again.edits.is_empty());
        assert_eq!(again.confirmed_vlt_uuids, result.confirmed_vlt_uuids);
    }

    #[test]
    fn refusal_on_another_release_preserves_an_independent_matching_pin() {
        let lock = lock_with(&[&registry_entry(), r#""~npm~ms@2.1.3": [0,"ms"]"#]);
        let left_pad = dep("left-pad", "1.3.0", Some(SHA));
        let mut other = left_pad.clone();
        other.patch_uuid = "shared".into();
        let mut losing = dep("ms", "2.1.3", Some("sha512-OLD"));
        losing.patch_uuid = "shared".into();
        let ms = dep("ms", "2.1.3", Some("sha512-MS"));
        let expected = rewrite(&lock, &[left_pad.clone(), ms.clone()]);
        let result = rewrite(&lock, &[left_pad, other, losing, ms]);
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
        assert_eq!(result.refused_vlt_uuids, ["shared".to_string()].into());
        assert_eq!(result.confirmed_vlt_uuids, expected.confirmed_vlt_uuids);
        assert_eq!(result.files, expected.files);
        assert_eq!(result.edits, expected.edits);
    }

    #[test]
    fn a_displaced_patch_cannot_supersede_an_independent_pin_elsewhere() {
        let lock = lock_with(&[&registry_entry(), r#""~npm~ms@2.1.3": [0,"ms"]"#]);
        let independent = dep("ms", "2.1.3", Some("sha512-EARLY"));
        let mut shared_ms = dep("ms", "2.1.3", Some("sha512-OTHER"));
        let mut shared_lp = dep("left-pad", "1.3.0", Some("sha512-SHARED"));
        shared_lp.patch_uuid = "shared".into();
        shared_ms.patch_uuid = "shared".into();
        let later = dep("left-pad", "1.3.0", Some(SHA));
        let expected = rewrite(&lock, &[independent.clone(), later.clone()]);
        for grants in [
            [
                independent.clone(),
                shared_ms.clone(),
                shared_lp.clone(),
                later.clone(),
            ],
            [shared_lp, later, independent, shared_ms],
        ] {
            let result = rewrite(&lock, &grants);
            assert_eq!(result.confirmed_vlt_uuids, expected.confirmed_vlt_uuids);
            assert_eq!(result.refused_vlt_uuids, ["shared".to_string()].into());
            assert_eq!(result.files, expected.files);
            assert_eq!(result.edits.len(), 2);
            assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
            assert!(result.warnings[0].detail.contains("left-pad@1.3.0"));
            let again = rewrite(&result.files[VLT_LOCK], &grants);
            assert!(again.files.is_empty() && again.edits.is_empty());
            assert_eq!(again.confirmed_vlt_uuids, result.confirmed_vlt_uuids);
            assert_eq!(again.refused_vlt_uuids, result.refused_vlt_uuids);
            assert_eq!(again.warnings, result.warnings);
        }
    }

    #[test]
    fn agreeing_grants_do_not_create_a_cross_release_cycle() {
        let lock = lock_with(&[&registry_entry(), r#""~npm~ms@2.1.3": [0,"ms"]"#]);
        let first = dep("left-pad", "1.3.0", Some(SHA));
        let mut agrees = first.clone();
        agrees.patch_uuid = "loser".into();
        let mut loses = dep("ms", "2.1.3", Some("sha512-OLD"));
        loses.patch_uuid = agrees.patch_uuid.clone();
        let mut wins = dep("ms", "2.1.3", Some("sha512-NEW"));
        wins.patch_uuid = first.patch_uuid.clone();
        let expected = rewrite(&lock, &[first.clone(), wins.clone()]);
        let grants = [first, agrees, loses, wins];
        let result = rewrite(&lock, &grants);
        assert_eq!(result.confirmed_vlt_uuids, expected.confirmed_vlt_uuids);
        assert_eq!(result.refused_vlt_uuids, ["loser".into()].into());
        assert_eq!(result.files, expected.files);
        assert_eq!(result.edits, expected.edits);
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
        assert!(result.warnings[0].detail.contains("ms@2.1.3"));
        let again = rewrite(&result.files[VLT_LOCK], &grants);
        assert!(again.files.is_empty() && again.edits.is_empty());
        assert_eq!(again.confirmed_vlt_uuids, result.confirmed_vlt_uuids);
        assert_eq!(again.refused_vlt_uuids, result.refused_vlt_uuids);
        assert_eq!(again.warnings, result.warnings);
    }

    #[test]
    fn refusing_a_patch_keeps_lookup_warnings_for_its_other_releases() {
        let lock = lock_with(&[&registry_entry()]);
        let invalid = dep("left-pad", "1.3.0", None);
        let mut missing = dep("missing", "1.0.0", Some(SHA));
        missing.patch_uuid = invalid.patch_uuid.clone();
        let mut valid = dep("left-pad", "1.3.0", Some(SHA));
        valid.patch_uuid = invalid.patch_uuid.clone();
        let result = rewrite(&lock, &[invalid, missing.clone(), missing, valid]);
        assert_eq!(
            codes(&result),
            [
                "redirect_vlt_missing_sha512",
                "redirect_vlt_entry_not_found"
            ]
        );
        assert_eq!(result.refused_vlt_uuids, ["uuid-left-pad".into()].into());
        assert!(result.confirmed_vlt_uuids.is_empty());
        assert!(result.files.is_empty() && result.edits.is_empty());
    }

    #[test]
    fn a_matching_grant_does_not_hide_an_intervening_winner_after_a_refusal() {
        let lock = lock_with(&[
            &registry_entry(),
            r#""~npm~ms@2.1.3": [0,"ms"]"#,
            r#""~npm~third@1.0.0": [0,"third"]"#,
        ]);
        let at = |uuid: &str, name, version, digest| {
            let mut grant = dep(name, version, Some(digest));
            grant.patch_uuid = uuid.into();
            grant
        };
        let third = at("first", "third", "1.0.0", SHA);
        let left = at("middle", "left-pad", "1.3.0", "sha512-MIDDLE");
        let ms = at("last", "ms", "2.1.3", SHA);
        let expected = rewrite(&lock, &[third.clone(), left.clone(), ms.clone()]);
        let grants = [
            third,
            at("a", "third", "1.0.0", "sha512-A"),
            at("a", "left-pad", "1.3.0", SHA),
            left,
            at("b", "left-pad", "1.3.0", SHA),
            at("b", "ms", "2.1.3", "sha512-B"),
            ms,
        ];
        let result = rewrite(&lock, &grants);
        assert_eq!(result.files, expected.files);
        assert_eq!(result.edits, expected.edits);
        assert_eq!(result.confirmed_vlt_uuids, expected.confirmed_vlt_uuids);
        assert_eq!(result.refused_vlt_uuids, ["a".into(), "b".into()].into());
        assert_eq!(result.warnings.len(), 2);
        assert!(result.warnings[0].detail.contains("left-pad@1.3.0"));
        assert!(result.warnings[1].detail.contains("ms@2.1.3"));
        let again = rewrite(&result.files[VLT_LOCK], &grants);
        assert!(again.files.is_empty() && again.edits.is_empty());
        assert_eq!(again.warnings, result.warnings);
    }

    #[test]
    fn conflicting_cross_release_orders_cannot_confirm_partial_pins() {
        let lock = lock_with(&[&registry_entry(), r#""~npm~ms@2.1.3": [0,"ms"]"#]);
        let at = |uuid: &str, name: &str| {
            let version = if name == "ms" { "2.1.3" } else { "1.3.0" };
            let mut grant = dep(name, version, Some(&format!("sha512-{uuid}")));
            grant.patch_uuid = uuid.into();
            grant
        };
        let cycle = [
            at("a", "ms"),
            at("b", "left-pad"),
            at("a", "left-pad"),
            at("b", "ms"),
        ];
        let result = rewrite(&lock, &cycle);
        assert!(result.files.is_empty() && result.edits.is_empty());
        assert!(result.confirmed_vlt_uuids.is_empty());
        assert_eq!(result.refused_vlt_uuids, ["a".into(), "b".into()].into());
        assert_eq!(result.warnings.len(), 2);
        assert!(result
            .warnings
            .iter()
            .all(|w| w.detail.contains("incompatible")));
        let independent = at("c", "ms");
        let expected = rewrite(&lock, std::slice::from_ref(&independent));
        let mut batch = vec![independent];
        batch.extend(cycle);
        let kept = rewrite(&lock, &batch);
        assert_eq!(kept.confirmed_vlt_uuids, expected.confirmed_vlt_uuids);
        assert_eq!(kept.files, expected.files);
        assert_eq!(kept.edits, expected.edits);
    }

    #[test]
    fn an_unsupported_instance_refuses_every_instance_of_the_dep_only() {
        let lock = format!(
            "{{\n  \"lockfileVersion\": 1,\n  \"nodes\": {{\n    \"{ID}\": [0,\"left-pad\",\"{REG_SHA}\"],\n    \"~npm~left-pad@1.3.0~peer.1\": [0, \"left-pad\"],\n    \"~npm~ms@2.1.3\": [0,\"ms\",\"{REG_SHA}\"]\n  }}\n}}\n"
        );
        let result = rewrite(
            &lock,
            &[
                dep("left-pad", "1.3.0", Some(SHA)),
                dep("ms", "2.1.3", Some(SHA)),
            ],
        );
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
        assert_eq!(result.edits.len(), 1);
        assert_eq!(result.edits[0].key.as_deref(), Some("ms@2.1.3"));
        assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        assert!(result.confirmed_vlt_uuids.contains("uuid-ms"));
    }

    #[test]
    fn a_name_mismatch_in_slot_one_is_unsupported() {
        let lock = lock_with(&[&format!("\"{ID}\": [0,\"other\",\"{REG_SHA}\"]")]);
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert_eq!(codes(&result), ["redirect_vlt_unsupported_lock_key"]);
    }

    #[test]
    fn lock_level_parse_refusals() {
        let refused = |text: &str| {
            lock_level_refusal(&files(&[(VLT_LOCK, text)]))
                .unwrap_err()
                .detail
        };
        assert!(refused("\u{feff}{}").contains("UTF-8 BOM"));
        assert!(refused("[]").contains("not a JSON object"));
        assert!(refused("{\"lockfileVersion\": 1.0}").contains("lockfileVersion 1.0"));
        let pretty = format!(
            "{{\n  \"lockfileVersion\": 1,\n  \"nodes\": {{\n    \"{ID}\": [\n      0,\n      \"left-pad\"\n    ]\n  }}\n}}\n"
        );
        assert!(refused(&pretty).contains("canonical layout"));
        // Each refusal names a remedy that works on that lock (#2889).
        // `vlt install` keeps an installed project's lock byte for byte,
        // and vlt reads neither a BOM nor a lock that is not an object.
        for (lock, remedy) in [
            (
                pretty.as_str(),
                "re-save it with `vlt ci` (or delete `node_modules` and run `vlt install`)",
            ),
            ("\u{feff}{}", "save the file without the byte-order mark"),
            (
                "[]",
                "is not a JSON object; restore it from version control",
            ),
            (
                "{\"lockfileVersion\": 2}",
                "update socket-patch if a newer vlt wrote it, otherwise restore the lock from \
                 version control",
            ),
            (
                "{\"lockfileVersion\": 1.0}",
                "update socket-patch if a newer vlt wrote it, otherwise restore the lock from \
                 version control",
            ),
        ] {
            let detail = refused(lock);
            // The remedy closes the detail: no alternative follows it that
            // would leave the refusal in place.
            assert!(detail.ends_with(remedy), "{lock}: {detail}");
            // No vlt command re-saves a lock vlt cannot read as written.
            if !detail.contains("canonical layout") {
                assert!(!detail.contains("`vlt "), "{lock}: {detail}");
            }
        }
        assert!(lock_level_refusal(&files(&[])).is_ok());
        assert!(lock_level_refusal(&files(&[(VLT_LOCK, "{\"nodes\": {}}")])).is_ok());
        let ok = lock_with(&[&registry_entry()]);
        assert!(lock_level_refusal(&files(&[(VLT_LOCK, &ok)])).is_ok());
    }

    #[test]
    fn a_git_remote_or_file_install_of_the_package_is_withheld() {
        let remote = "\"remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.3.0.tgz\": \
                      [0,\"left-pad\",\"sha512-r\"]";
        let lock = lock_with(&[remote, &registry_entry()]);
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert_eq!(codes(&result), ["redirect_vlt_custom_registry_skipped"]);
        assert!(result.warnings[0].detail.contains("remote~https_c++"));
        assert!(result.vlt_foreign_uuids.contains("uuid-left-pad"));
        assert!(result.confirmed_vlt_uuids.contains("uuid-left-pad"));
        assert_eq!(result.edits.len(), 1);

        let older = remote.replace("1.3.0.tgz", "1.2.0.tgz");
        let lock = lock_with(&[&older, &registry_entry()]);
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        assert!(result.vlt_foreign_uuids.is_empty());
    }

    /// #1601: a package that resolves only from a named alias or a
    /// scoped registry is skipped with one warning whose remedy is
    /// agent mode. Vendored mode refuses such an instance too, and a
    /// fresh `vlt install` can't move it to the default registry, so
    /// neither may be suggested.
    #[test]
    fn a_foreign_only_package_points_to_agent_mode_alone() {
        let scoped = |name: &str| {
            let mut d = dep(name, "1.3.0", Some(SHA));
            d.namespace = Some("@sc".into());
            d
        };
        let cases = [
            (
                "\"~acme~left-pad@1.3.0\": [0,\"left-pad\",\"sha512-A==\"]".to_string(),
                dep("left-pad", "1.3.0", Some(SHA)),
                "~acme~left-pad@1.3.0",
            ),
            (
                "\"~http_c++127.0.0.1_c18557+~@sc+sp@1.3.0\": [0,\"@sc/sp\",\"sha512-S==\"]"
                    .to_string(),
                scoped("sp"),
                "~http_c++127.0.0.1_c18557+~@sc+sp@1.3.0",
            ),
        ];
        for (node, dep, id) in cases {
            let lock = lock_with(&[&node]);
            let result = rewrite(&lock, std::slice::from_ref(&dep));
            assert_eq!(
                codes(&result),
                ["redirect_vlt_custom_registry_skipped"],
                "{id}"
            );
            let detail = &result.warnings[0].detail;
            assert!(detail.contains(id), "{detail}");
            assert!(detail.ends_with("(use agent mode)"), "{detail}");
            assert!(!detail.contains("vendored"), "{detail}");
            assert!(result.vlt_foreign_uuids.contains(&dep.patch_uuid), "{id}");
            assert!(result.edits.is_empty(), "{id}");
        }

        // A lock whose only nodes install the package from git or a
        // remote tarball gets the same single agent-mode warning.
        let remote = "\"remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.3.0.tgz\": \
                      [0,\"left-pad\",\"sha512-r\"]";
        let result = rewrite(
            &lock_with(&[remote]),
            &[dep("left-pad", "1.3.0", Some(SHA))],
        );
        assert_eq!(codes(&result), ["redirect_vlt_custom_registry_skipped"]);
        assert!(result.warnings[0].detail.ends_with("(use agent mode)"));

        // A vendored node beside a foreign one keeps its own remedy.
        let vendored = "\"file~.socket+vendor+npm+11111111-2222-4333-8444-555555555555+\
                        left-pad-1.3.0+node__modules+left-pad\": [0,\"left-pad\",null,\
                        \".socket/vendor/npm/11111111-2222-4333-8444-555555555555/left-pad-1.3.0/\
                        node_modules/left-pad\"]";
        let lock = lock_with(&[
            "\"~acme~left-pad@1.3.0\": [0,\"left-pad\",\"sha512-A==\"]",
            vendored,
        ]);
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert_eq!(
            codes(&result),
            [
                "redirect_vlt_custom_registry_skipped",
                "redirect_vlt_entry_vendored"
            ]
        );

        // Beside a default-registry instance the foreign one is still
        // named, with the same agent-only remedy.
        let lock = lock_with(&[
            "\"~acme~left-pad@1.3.0\": [0,\"left-pad\",\"sha512-A==\"]",
            &registry_entry(),
        ]);
        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert_eq!(codes(&result), ["redirect_vlt_custom_registry_skipped"]);
        assert!(result.warnings[0].detail.ends_with("(use agent mode)"));
        assert_eq!(result.edits.len(), 1);
    }

    #[test]
    fn missing_sha512_and_empty_sha512_refuse() {
        let lock = lock_with(&[&registry_entry()]);
        for sha in [None, Some("")] {
            let result = rewrite(&lock, &[dep("left-pad", "1.3.0", sha)]);
            assert_eq!(codes(&result), ["redirect_vlt_missing_sha512"]);
            assert!(result.refused_vlt_uuids.contains("uuid-left-pad"));
        }
    }

    #[test]
    fn non_npm_overrides_leave_everything_alone() {
        let mut other = dep("left-pad", "1.3.0", Some(SHA));
        other.ecosystem = "pypi".into();
        let mut result = RewriteResult::default();
        rewrite_vlt_lock(&files(&[(VLT_CONFIG, "{}")]), &[other], false, &mut result);
        assert!(result.warnings.is_empty());
    }

    /// #372: vlt 1.3 records the brotli bit (4) on a node that resolved
    /// the registry's `.tar.br` alternate. Such a lock is canonical; the
    /// pin points the node at the hosted `.tgz`, so it clears bit 4 (and
    /// keeps dev/optional), which is what `vlt install` saves for it.
    #[test]
    fn a_vlt_1_3_brotli_lock_is_pinned_with_the_brotli_bit_cleared() {
        const BR_URL: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tar.br";
        let peer = "~npm~left-pad@1.3.0~peer.1";
        let lock = lock_with(&[
            &format!("\"{ID}\": [4,\"left-pad\",\"{REG_SHA}\",\"{BR_URL}\"]"),
            &format!("\"{peer}\": [6,\"left-pad\",\"{REG_SHA}\",\"{BR_URL}\"]"),
            "\"~npm~other@1.0.0\": [5,\"other\",\"sha512-O==\"]",
        ]);
        assert!(lock_level_refusal(&files(&[(VLT_LOCK, &lock)])).is_ok());

        let result = rewrite(&lock, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert!(codes(&result).is_empty(), "{:?}", result.warnings);
        assert!(result.confirmed_vlt_uuids.contains("uuid-left-pad"));
        let written = &result.files[VLT_LOCK];
        assert!(written.contains(&format!("\"{ID}\": [0,\"left-pad\",\"{SHA}\",\"{URL}\"]")));
        assert!(written.contains(&format!("\"{peer}\": [2,\"left-pad\",\"{SHA}\",\"{URL}\"]")));
        assert!(written.contains("\"~npm~other@1.0.0\": [5,\"other\",\"sha512-O==\"]"));
        let originals: Vec<_> = result.edits.iter().map(|e| e.original.clone()).collect();
        assert!(originals.contains(&Some(Value::String(format!(
            "\"{ID}\": [4,\"left-pad\",\"{REG_SHA}\",\"{BR_URL}\"]"
        )))));

        // A re-run over its own pin is a no-op.
        let again = rewrite(written, &[dep("left-pad", "1.3.0", Some(SHA))]);
        assert!(again.edits.is_empty(), "{:?}", again.edits);
    }
}
