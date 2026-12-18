//! yarn berry (4.x) vendor backend: paired `package.json` resolutions +
//! `yarn.lock` entry surgery.
//!
//! Berry verifies every install against the sha512 of the *converted cache
//! zip* (`checksum: 10c0/<hex>`), so a lock-only rewrite à la classic is not
//! enough — but the full recipe is reproducible offline:
//!
//! 1. `package.json` gains `"resolutions": {"<name>": "file:./<rel-tgz>"}`
//!    (the dependency ranges stay untouched);
//! 2. `yarn.lock` replaces the `"<name>@npm:<range>"` entry with the exact
//!    entry yarn emits for that resolution — key and resolution locator
//!    embed the ROOT WORKSPACE NAME (from the lock's `@workspace:.` entry)
//!    and the relative tgz path, `hash=` is the first 6 hex chars of
//!    sha512(tgz bytes), and `checksum:` is `10c0/` + sha512 of the
//!    deterministic cache zip rebuilt by [`super::berry_zip`].
//!
//! A fresh checkout of exactly {package.json, yarn.lock, .yarnrc.yml,
//! .socket/} then passes `yarn install --immutable --check-cache` fully
//! offline.
//!
//! Fail-closed gates, all BEFORE any write: the checksum recipe only holds
//! for cacheKey `10c0` (compressionLevel 0, the yarn 4 default —
//! `compressionLevel: mixed` changes both the cacheKey and the checksum), and
//! a user-authored resolutions entry for the same package is never
//! overwritten. The pair is committed package.json-first, lock-second, and
//! the package.json edit is unwound when the lock write fails — a resolutions
//! entry without its lock counterpart would make a plain `yarn install`
//! re-resolve and rewrite the lock underneath the user.
//!
//! Line endings: yarn writes a file it creates with `os.EOL` — so on Windows
//! BOTH files are CRLF (a fresh `yarn.lock`, and a `package.json` it first
//! pretty-prints) — and keeps each file's majority ending on every later
//! write; a `core.autocrlf` checkout makes them CRLF on any OS. The lock
//! entry is spliced in the file's own terminator and the `resolutions`
//! entry is spliced into `package.json` as a span edit
//! ([`super::npm_dir::splice_json`]: every other byte of the manifest stays
//! as it is), so vendor + revert round-trip both byte-exactly. A
//! file mixing CRLF and LF is refused before any write
//! (`vendor_yarn_berry_mixed_line_endings`, see
//! [`refuse_mixed_line_endings`]); a revert never refuses on line endings.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

use crate::formats::yarn::berry_entry::{render_pinned_entry, Pin};
use crate::formats::yarn::berry_gates::{self, BerryGate, Yarnrc, SUPPORTED_CACHE_KEY};
use crate::formats::yarn::berry_prune::{
    cut_descriptors, declared_descriptors, descriptor_declared, prune_unreferenced,
};
use crate::formats::yarn::berry_rc_deps::rc_declared_descriptors;
use crate::formats::yarn::blocks::{
    berry_field, block_eol, replace_block, scan_blocks, with_body_field, LockBlock,
};
use crate::formats::yarn::patterns::{pattern_real_name, split_berry_key_patterns, split_pattern};
use crate::formats::yarn::stanzas::{stanza_key, stanza_lines, BerryStanzas};
use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;
use crate::utils::fs::{
    atomic_write_bytes_preserving_mode, read_regular_to_bytes, read_regular_to_string,
};
use crate::utils::line_endings::LineEndings;
use crate::utils::npm_range::npm_range_admits;
use crate::utils::redact::redact_url;
use crate::utils::uri::encode_uri_component;

#[cfg(test)]
use super::berry_zip::berry_cache_checksum_10c0;
use super::common::{parse_json_manifest, refused};
use super::npm_common::{
    guard_revert_uuid_dir, vendor_npm_family, NpmCommit, NpmCoords, NpmLockBackend, NpmStagedPack,
    NpmVendorRequest, WireCx,
};
use super::npm_dir::splice_manifest;
use super::parse_memo::ParseMemo;
use super::path::parse_vendor_path;
use super::revert::{self, KeepPolicy};
use super::source::PackageSource;
use super::state::{PnpmMeta, VendorEntry, WiringAction, WiringRecord};
use super::yarn_classic_lock::{
    forget_block_scans, lines_to_json, read_yarn_lock, revert_recorded_block, scan_blocks_shared,
};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorWarning};

const YARN_LOCK: &str = "yarn.lock";
const PACKAGE_JSON: &str = "package.json";
const YARNRC: &str = ".yarnrc.yml";

/// The run's project-`package.json` parse: the `resolutions` gate reads the
/// manifest once per patched package. See [`ParseMemo`].
static PKG_JSON_MEMO: ParseMemo<Value> = ParseMemo::new();

/// Wiring kinds this backend owns.
const KIND_RESOLUTION: &str = "yarn_berry_resolution";
const KIND_LOCK_ENTRY: &str = "yarn_berry_lock_entry";
/// An entry the pin left unreachable and vendoring dropped (or a shared
/// key that lost a descriptor, #737): `original` holds the entry's lines,
/// `new` the rewritten lines (absent when the whole entry went). Revert
/// puts the original back.
const KIND_LOCK_ENTRY_PRUNED: &str = "yarn_berry_lock_entry_pruned";

/// Vendor one installed npm package into a yarn-berry (4.x, cacheKey 10c0)
/// project. Same contract as [`super::npm_lock::vendor_npm`]: refuse-early,
/// wire-last; `entry` is `None` for dry runs and the in-sync re-run. The
/// flow is [`vendor_npm_family`]'s; [`YarnBerryBackend`] is the berry lock
/// grammar.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_yarn_berry<'a>(
    purl: &str,
    _installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    _sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    _force: bool,
    service: Option<&super::VendorServiceConfig>,
) -> VendorOutcome {
    vendor_npm_family(
        &YarnBerryBackend,
        NpmVendorRequest {
            purl,
            project_root,
            record,
            vendored_at,
            dry_run,
            service,
        },
    )
    .await
}

/// The yarn-berry half of [`vendor_yarn_berry`].
struct YarnBerryBackend;

/// [`YarnBerryBackend`]'s pre-flight product: the gated lock and project
/// `package.json`, and the one lock entry the wiring replaces.
struct YarnBerryPlan {
    lock_text: String,
    blocks: std::sync::Arc<Vec<LockBlock>>,
    /// The root workspace's name (the lock key/resolution embed it).
    workspace: String,
    pkg_bytes: Vec<u8>,
    pkg: std::sync::Arc<Value>,
    /// A taken-over user `resolutions` pin's value (see
    /// [`resolutions_gate`]).
    takeover_original: Option<String>,
    /// Index of the replaceable entry in `blocks`.
    target_idx: usize,
    /// The entry is already one of our `file:` entries.
    target_is_ours: bool,
}

impl NpmLockBackend for YarnBerryBackend {
    type Plan = YarnBerryPlan;

    fn flavor(&self) -> Option<&'static str> {
        Some("yarn-berry")
    }

    async fn preflight(
        &self,
        project_root: &Path,
        coords: &NpmCoords,
        warnings: &mut Vec<VendorWarning>,
    ) -> Result<YarnBerryPlan, Box<VendorOutcome>> {
        let (name, version) = (coords.name.as_str(), coords.version.as_str());

        // ── 2. Lockfile + cacheKey gate ───────────────────────────────────
        let lock_text = read_yarn_lock(project_root).await?;
        // A uniformly CRLF lock (what yarn writes on Windows) is spliced in
        // its own line ending below; only a mixed one is refused.
        if let Some(outcome) = refuse_mixed_line_endings(YARN_LOCK, &lock_text) {
            return Err(Box::new(outcome));
        }
        let blocks = scan_blocks_shared(&lock_text);
        if let Some(outcome) = refuse_unsupported_cache(&lock_text) {
            return Err(Box::new(outcome));
        }

        // ── 3. .yarnrc.yml knobs that change the checksum ───────────────
        if let Some(outcome) = refuse_unsupported_compression(project_root).await {
            return Err(Box::new(outcome));
        }

        // ── 4. Root workspace name (the lock key/resolution embed it) ────
        let workspace = root_workspace_gate(&blocks)?;

        // ── 5. package.json + user-override conflict gate ─────────────────
        let pkg_bytes = match read_regular_to_bytes(&project_root.join(PACKAGE_JSON)).await {
            Ok(b) => b,
            Err(e) => {
                return Err(Box::new(refused(
                    "vendor_yarn_berry_manifest_unreadable",
                    format!("cannot read the project {PACKAGE_JSON}: {e}"),
                )));
            }
        };
        // Its layout (BOM, indent, line ending, trailing newline) carries
        // into the rewritten bytes; a mixed-ending file has none to carry.
        if let Some(outcome) =
            refuse_mixed_line_endings(PACKAGE_JSON, &String::from_utf8_lossy(&pkg_bytes))
        {
            return Err(Box::new(outcome));
        }
        let pkg = match PKG_JSON_MEMO.parse(&pkg_bytes, || parse_json_manifest(&pkg_bytes)) {
            Ok(v) => v,
            Err(e) => {
                return Err(Box::new(refused(
                    "vendor_yarn_berry_manifest_unreadable",
                    format!("{PACKAGE_JSON} is not parseable JSON: {e}"),
                )));
            }
        };
        let Some(pkg_obj) = pkg.as_object() else {
            return Err(Box::new(refused(
                "vendor_yarn_berry_manifest_unreadable",
                format!("{PACKAGE_JSON} root is not an object"),
            )));
        };
        let takeover_original = resolutions_gate(pkg_obj, name, version)?;

        // ── 6. The single replaceable lock entry ──────────────────────────
        let scan = scan_berry_target(&blocks, name, version)?;
        // An `alias@npm:<name>@…` descriptor consumes the patched package
        // under a different ident; the bare-name resolutions entry vendoring
        // writes can never move it, so that copy keeps installing the
        // UNPATCHED bytes. Surface every such entry loudly instead of
        // silently part-patching.
        for key in &scan.alias_keys {
            warnings.push(VendorWarning::new(
                "vendor_alias_entry_skipped",
                format!(
                    "{YARN_LOCK} entry `{key}` consumes {name}@{version} through an npm: alias; \
                     the bare-name resolutions entry vendoring writes cannot move aliased \
                     descriptors, so that copy keeps installing the UNPATCHED registry bytes"
                ),
            ));
        }
        // A `file:` / url / `portal:` / `link:` / `exec:` / git copy of the
        // package under ANOTHER dependency name (`lp2@file:…`, #939,
        // #1630): the name-keyed resolutions entry never moves it, so it
        // keeps installing the unpatched bytes. Named, like the alias
        // entries above.
        let other_name =
            super::yarn_copies::other_name_copies(project_root, &lock_text, name, version).await;
        // The package IS installed, only under other names, and `yarn
        // install` can't re-lock those copies: not "not found" (#939).
        // Only a copy that says it is `name@version` proves that; an
        // unreadable one may be another package (#1516).
        let keys: Vec<&str> = other_name
            .iter()
            .filter(|c| c.identified)
            .map(|c| c.key.as_str())
            .collect();
        if scan.target.is_none() && scan.alias_keys.is_empty() && !keys.is_empty() {
            return Err(Box::new(refused(
                "vendor_lock_entry_not_rewritable",
                format!(
                    "{YARN_LOCK} installs {name}@{version} only under other dependency names \
                     ({}), which the name-keyed resolutions entry vendoring writes can never \
                     reach (`yarn install` will not help); depend on `{name}` from the \
                     registry to vendor it",
                    keys.join(", ")
                ),
            )));
        }
        for copy in other_name {
            let key = &copy.key;
            let origin = super::yarn_copies::copy_origin(&copy.source);
            warnings.push(VendorWarning::new(
                "vendor_copy_unpatched",
                if copy.identified {
                    format!(
                        "{YARN_LOCK} entry `{key}` installs {name}@{version} under another \
                         dependency name, from {origin}; the name-keyed resolutions entry \
                         vendoring writes never reaches it, so that copy stays UNPATCHED"
                    )
                } else if copy.versionless {
                    format!(
                        "{YARN_LOCK} entry `{key}` installs {name} under another dependency \
                         name, from {origin}, whose package.json names no version, so it may \
                         be {name}@{version}; the name-keyed resolutions entry vendoring \
                         writes never reaches it, so if it is, that copy stays UNPATCHED"
                    )
                } else {
                    // An unidentified `portal:` / `link:` copy has no
                    // version to name (#1540, #1561).
                    let what =
                        if matches!(copy.source, crate::formats::yarn::copy::CopyRef::Linked(..)) {
                            "a package".to_string()
                        } else {
                            format!("version {version}")
                        };
                    format!(
                        "{YARN_LOCK} entry `{key}` installs {what} under another \
                         dependency name, from {origin}, whose package can't be read, so it \
                         may be {name}@{version}; the name-keyed resolutions entry vendoring \
                         writes never reaches it, so if it is, that copy stays UNPATCHED"
                    )
                },
            ));
        }
        let (target_idx, target_is_ours) = target_gate(&scan, name, version)?;
        Ok(YarnBerryPlan {
            lock_text,
            blocks,
            workspace,
            pkg_bytes,
            pkg,
            takeover_original,
            target_idx,
            target_is_ours,
        })
    }

    async fn wire(
        &self,
        plan: YarnBerryPlan,
        cx: &WireCx<'_>,
        staged: &mut NpmStagedPack,
        _warnings: &mut Vec<VendorWarning>,
    ) -> Result<Option<NpmCommit>, String> {
        let YarnBerryPlan {
            lock_text,
            blocks,
            workspace,
            pkg_bytes,
            pkg,
            takeover_original,
            target_idx,
            target_is_ours,
        } = plan;
        let name = cx.coords.name.as_str();
        let project_root = cx.project_root;
        let target = &blocks[target_idx];
        let rel_tgz = staged.rel_tgz.clone();
        // The resolutions spec — `file:./` spelling per the B3 fixture.
        let spec = format!("file:./{rel_tgz}");
        let packed = &mut staged.packed;

        // ── 8. Berry identity facts of the packed tarball ─────────────────
        // A reuse hands over the exact bytes it verified; a fresh pack is
        // re-read and must still be the bytes the pack hashed (the lock's
        // checksum and `hash=` are derived from these, so a file swapped
        // after verification must fail, never be pinned).
        let reused = staged.verified_bytes.is_some();
        let tgz_bytes = match staged.verified_bytes.take() {
            Some(bytes) => bytes,
            None => tokio::fs::read(project_root.join(&rel_tgz))
                .await
                .map_err(|e| format!("cannot re-read the packed tarball: {e}"))?,
        };
        if hex::encode(Sha256::digest(&tgz_bytes)) != packed.sha256_hex {
            return Err(format!(
                "the packed tarball {rel_tgz} changed on disk after it was verified"
            ));
        }
        let tgz_sha512 = hex::encode(Sha512::digest(&tgz_bytes));
        // `hash=` — the first 6 hex chars of sha512(tgz): the lock-committed
        // tamper guard on the tarball itself (flips on any byte edit).
        let hash6 = &tgz_sha512[..6];
        let locator = encode_uri_component(&format!("{workspace}@workspace:."));
        let resolution =
            format!("{name}@file:./{rel_tgz}#./{rel_tgz}::hash={hash6}&locator={locator}");
        // The service is the authority for the checksum of these bytes.
        let mut service_serves_other_bytes = false;
        if packed.yarn_berry10c0.is_none() {
            if let Some(cfg) = cx.service.filter(|cfg| cfg.service_enabled()) {
                if let super::service_fetch::ServiceArtifact::Ready(archive) =
                    super::service_fetch::fetch_verified_archive(cfg, &cx.record.uuid).await
                {
                    if hex::encode(Sha256::digest(&archive.bytes)) == packed.sha256_hex {
                        packed.yarn_berry10c0 = archive.yarn_berry10c0;
                    } else {
                        service_serves_other_bytes = true;
                    }
                }
            }
        }
        // A reused ledger entry written before the checksum was recorded (or
        // by another npm flavor) carries none. When the service cannot vouch
        // (offline, unavailable, or serving other bytes) but our own lock
        // entry already pins `hash=` of these verified bytes, it was written
        // from them, so an in-sync re-run can keep its checksum. Such a
        // checksum only re-wires; it is never recorded in the ledger.
        let mut recovered_from_lock = false;
        if packed.yarn_berry10c0.is_none()
            && reused
            && target_is_ours
            && berry_field(&target.lines, "resolution") == Some(resolution.as_str())
        {
            if let Some(c) = berry_field(&target.lines, "checksum") {
                let full = if c.contains('/') {
                    c.to_string()
                } else {
                    format!("{SUPPORTED_CACHE_KEY}/{c}")
                };
                if valid_berry_checksum(&full) {
                    packed.yarn_berry10c0 = Some(full);
                    recovered_from_lock = true;
                }
            }
        }
        let checksum = match packed.yarn_berry10c0.as_deref().filter(|c| valid_berry_checksum(c)) {
            Some(c) => checksum_in_lock_spelling(&lock_text, c),
            // A reused tarball is kept as is, so retrying cannot help when
            // the service serves other bytes: only a fresh vendor can wire it.
            None if reused && service_serves_other_bytes => return Err(format!("the patch service now serves other bytes than the committed {rel_tgz}, and no Yarn Berry checksum is recorded for it; restore yarn.lock from version control, or {}", super::common::REVERT_ALL_AND_REVENDOR)),
            None if reused => return Err(format!("no Yarn Berry checksum is recorded for the committed {rel_tgz}; re-run online so the patch service can supply it")),
            None => return Err(format!("the patch service supplied no Yarn Berry checksum for {name}; retry after the server artifact is ready")),
        };

        // ── 9. The replacement lock entry (verbatim B3 shape) ─────────────
        let lock_key = format!("\"{name}@file:./{rel_tgz}::locator={locator}\"");
        // Yarn builds a `file:` entry from the tarball's own package.json,
        // whose `bin` keeps its published spelling where the registry
        // entry's is normalized (#718), and which never gets the npm
        // resolver's implicit `node-gyp` dependency (#737). A tarball
        // without a readable manifest keeps the registry's fields (yarn
        // cannot install it either way).
        let tarball_manifest = crate::patch::package::read_archive_member(&tgz_bytes, PACKAGE_JSON)
            .ok()
            .flatten()
            .and_then(|manifest| serde_json::from_slice::<Value>(&manifest).ok())
            .filter(Value::is_object);
        // The exact entry yarn 4 emits for a resolutions-driven `file:`
        // tarball (the B3 fixture shape), fields in yarn's order (#697).
        let lock_key_line = format!("{lock_key}:");
        let new_lines = render_pinned_entry(
            &target.lines[1..],
            &Pin {
                key_line: &lock_key_line,
                resolution: &resolution,
                checksum: Some(&checksum),
                manifest: tarball_manifest.as_ref(),
            },
        );

        // ── 10. In-sync hot path: nothing to write, nothing to record ─────
        let pkg_obj = pkg.as_object().expect("validated in the pre-flight");
        let existing_res = pkg_obj.get("resolutions").and_then(|r| r.get(name));
        let pkg_in_sync = existing_res.and_then(Value::as_str) == Some(spec.as_str());
        if pkg_in_sync && target_is_ours && target.lines == new_lines {
            return Ok(None);
        }

        // ── 11. Build both new byte images, then commit pkg-first/lock-second
        let existing_entry = existing_res.is_some();
        let created_resolutions = !pkg_obj.contains_key("resolutions");
        let mut new_pkg = (*pkg).clone();
        {
            let obj = new_pkg.as_object_mut().expect("validated above");
            let res = obj
                .entry("resolutions".to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Some(res_obj) = res.as_object_mut() else {
                return Err("resolutions table vanished mid-edit".to_string());
            };
            res_obj.insert(name.to_string(), Value::String(spec.clone()));
        }
        // package.json is the user's file: the entry goes in as a span
        // edit and every other byte stays as it is.
        let new_pkg_bytes = splice_manifest(PACKAGE_JSON, &pkg_bytes, &new_pkg)?;
        let mut new_lock_text = replace_block(
            &lock_text,
            target,
            &new_lines,
            block_eol(&lock_text, target),
        );
        // The entries only the dropped dependency edges reached go too, or
        // yarn deletes them on the next install (#737).
        let pruned = {
            let cut = cut_descriptors(&target.lines.join("\n"), &new_lines.join("\n"));
            if cut.is_empty() {
                Vec::new()
            } else {
                let mut doc = BerryStanzas::parse(&new_lock_text);
                let mut moved = Vec::new();
                let protected = new_pkg
                    .get("resolutions")
                    .and_then(Value::as_object)
                    .map(|table| {
                        table
                            .keys()
                            .filter_map(|sel| {
                                crate::formats::yarn::patterns::resolution_selector_target(sel)
                                    .map(str::to_string)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let pruned = prune_unreferenced(&mut doc.stanzas, cut, &protected, &mut moved);
                if !pruned.is_empty() {
                    new_lock_text = doc.render(&moved);
                }
                pruned
            }
        };
        commit_pair(
            project_root,
            &new_pkg_bytes,
            &pkg_bytes,
            new_lock_text.as_bytes(),
        )
        .await?;

        let wiring = vec![
            WiringRecord {
                file: PACKAGE_JSON.to_string(),
                kind: KIND_RESOLUTION.to_string(),
                // Rewritten when replacing our own stale entry (no
                // `original` — never record our own edit as a pre-vendor
                // fragment) or a taken-over user pin (whose value IS the
                // `original`, restored verbatim on revert).
                action: if existing_entry {
                    WiringAction::Rewritten
                } else {
                    WiringAction::Added
                },
                key: Some(name.to_string()),
                original: takeover_original.map(Value::String),
                new: Some(Value::String(spec)),
            },
            WiringRecord {
                file: YARN_LOCK.to_string(),
                kind: KIND_LOCK_ENTRY.to_string(),
                action: WiringAction::Rewritten,
                key: Some(lock_key),
                original: if target_is_ours {
                    None
                } else {
                    Some(lines_to_json(&target.lines))
                },
                new: Some(lines_to_json(&new_lines)),
            },
        ];
        let stanza_lines =
            |text: &str| -> Vec<String> { text.lines().map(str::to_string).collect() };
        let mut wiring = wiring;
        wiring.extend(pruned.into_iter().map(|p| {
            WiringRecord {
                file: YARN_LOCK.to_string(),
                kind: KIND_LOCK_ENTRY_PRUNED.to_string(),
                action: WiringAction::Rewritten,
                key: stanza_key(&p.before).map(str::to_string),
                original: Some(lines_to_json(&stanza_lines(&p.before))),
                new: p
                    .after
                    .as_deref()
                    .map(|after| lines_to_json(&stanza_lines(after))),
            }
        }));
        Ok(Some(NpmCommit {
            wiring,
            // Whether this run created the `resolutions` table, in the
            // ledger's package.json table flag (shared across a project's
            // entries, so whichever revert empties the table drops it).
            pnpm: Some(PnpmMeta {
                created_overrides_table: created_resolutions,
                ..PnpmMeta::default()
            }),
            yarn_berry10c0: packed
                .yarn_berry10c0
                .clone()
                .filter(|_| !recovered_from_lock),
            ..NpmCommit::default()
        }))
    }

    fn manifest_warning(&self, name: &str, version: &str) -> VendorWarning {
        VendorWarning::new(
            "vendor_dep_manifest_stale",
            format!(
                "the patch rewrites {name}@{version}'s package.json; the yarn.lock entry \
                 keeps the registry entry's dependency fields — if the patch changed \
                 dependencies, run `yarn install` once to refresh them"
            ),
        )
    }
}

/// [`vendor_yarn_berry`]'s step 4: the root workspace's name (the lock
/// key/resolution embed it).
fn root_workspace_gate(blocks: &[LockBlock]) -> Result<String, Box<VendorOutcome>> {
    root_workspace_name(blocks).ok_or_else(|| {
        Box::new(refused(
            "vendor_lockfile_version_unsupported",
            "yarn.lock has no root `<name>@workspace:.` entry; cannot build the \
             workspace-bound file: locator"
                .to_string(),
        ))
    })
}

/// [`vendor_yarn_berry`]'s step-5 conflict gate over the project
/// `package.json`'s `resolutions`. A user-authored BARE-name pin to the
/// exact version being vendored is TAKEN OVER (its value is rewritten to
/// our spec — the pin already forced this exact version, so semantics are
/// preserved — and recorded as the wiring `original` so revert restores
/// it): `Ok(Some(version))`. Anything else overriding the same package,
/// parent-scoped selectors included, still refuses.
fn resolutions_gate(
    pkg_obj: &serde_json::Map<String, Value>,
    name: &str,
    version: &str,
) -> Result<Option<String>, Box<VendorOutcome>> {
    let mut takeover_original: Option<String> = None;
    if let Some(res) = pkg_obj.get("resolutions") {
        let Some(res_obj) = res.as_object() else {
            return Err(Box::new(refused(
                "vendor_override_conflict",
                format!("{PACKAGE_JSON} `resolutions` is not an object"),
            )));
        };
        for (selector, value) in res_obj {
            // The package the selector overrides, through any parent scope
            // (`pkg-a/left-pad`, `**/left-pad`): yarn applies those before
            // our bare pin, so they conflict just like a bare entry (#783).
            if crate::formats::yarn::patterns::resolution_selector_target(selector) != Some(name) {
                continue;
            }
            // Our own (possibly stale-uuid) entry is fine to overwrite; a
            // user-authored override is never clobbered silently. Vendoring
            // only ever writes the bare `name` key, so a parent-scoped
            // selector pointing into .socket/vendor is not ours.
            let ours = selector == name
                && value
                    .as_str()
                    .is_some_and(|v| parse_vendor_path(v).is_some_and(|p| p.eco == "npm"));
            if ours {
                continue;
            }
            if selector == name && value.as_str() == Some(version) {
                takeover_original = Some(version.to_string());
                continue;
            }
            return Err(Box::new(refused(
                "vendor_override_conflict",
                format!(
                    "{PACKAGE_JSON} already has a resolutions entry for `{selector}` \
                     ({value}); vendor will not overwrite a user-authored override (only \
                     a bare exact-version pin `\"{name}\": \"{version}\"` is taken over \
                     automatically; parent-scoped selectors always refuse)"
                ),
            )));
        }
    }
    Ok(takeover_original)
}

/// [`vendor_yarn_berry`]'s step-6 gate over the target scan: the one
/// replaceable entry, as `(index into blocks, is_ours)`.
fn target_gate(
    scan: &BerryTargetScan,
    name: &str,
    version: &str,
) -> Result<(usize, bool), Box<VendorOutcome>> {
    match scan.target {
        Some(target) => Ok(target),
        None => {
            if !scan.alias_keys.is_empty() {
                return Err(Box::new(refused(
                    "vendor_lock_entry_not_found",
                    format!(
                        "{YARN_LOCK} resolves {name}@{version} only through npm: alias \
                         descriptors ({}); berry resolutions are name-keyed and cannot \
                         reach aliased descriptors, so vendoring cannot rewire this \
                         project's copy",
                        scan.alias_keys.join(", ")
                    ),
                )));
            }
            Err(Box::new(refused(
                "vendor_lock_entry_not_found",
                format!(
                    "{YARN_LOCK} has no `{name}@npm:` entry resolving {version} — make sure \
                     the package is installed and locked (`yarn install`) before vendoring"
                ),
            )))
        }
    }
}

/// The project as [`vendor_yarn_berry`]'s steps 2–5 leave it: the lock
/// gated on its line endings, scanned into blocks and gated (cacheKey,
/// `.yarnrc.yml`, root workspace), the project `package.json` gated on its
/// line endings and parsed. Read once for the vendor
/// loop's download plan ([`preflight_packages`]); the loop itself runs the
/// same steps inline, per package, and refuses with the codes returned
/// here.
pub(super) struct BerryProject {
    blocks: std::sync::Arc<Vec<LockBlock>>,
    pkg: Value,
    lock_text: std::sync::Arc<str>,
}

/// Read the project as [`vendor_yarn_berry`]'s steps 2–5 do — the lock
/// scanned and gated (cacheKey, `.yarnrc.yml`, root workspace), the
/// project `package.json` parsed — once, for the download plan; refuses
/// with the loop's codes.
pub(super) async fn read_project(project_root: &Path) -> Result<BerryProject, &'static str> {
    let code = |o: VendorOutcome| super::npm_common::refusal_code(&o);
    let lock_text = read_yarn_lock(project_root)
        .await
        .map_err(|o| super::npm_common::refusal_code(&o))?;
    if let Some(outcome) = refuse_mixed_line_endings(YARN_LOCK, &lock_text) {
        return Err(code(outcome));
    }
    let blocks = scan_blocks_shared(&lock_text);
    if let Some(outcome) = refuse_unsupported_cache(&lock_text) {
        return Err(code(outcome));
    }
    if let Some(outcome) = refuse_unsupported_compression(project_root).await {
        return Err(code(outcome));
    }
    root_workspace_gate(&blocks).map_err(|o| super::npm_common::refusal_code(&o))?;
    let pkg_bytes = read_regular_to_bytes(&project_root.join(PACKAGE_JSON))
        .await
        .map_err(|_| "vendor_yarn_berry_manifest_unreadable")?;
    if let Some(outcome) =
        refuse_mixed_line_endings(PACKAGE_JSON, &String::from_utf8_lossy(&pkg_bytes))
    {
        return Err(code(outcome));
    }
    let pkg: Value =
        parse_json_manifest(&pkg_bytes).map_err(|_| "vendor_yarn_berry_manifest_unreadable")?;
    if !pkg.is_object() {
        return Err("vendor_yarn_berry_manifest_unreadable");
    }
    Ok(BerryProject {
        blocks,
        pkg,
        lock_text: std::sync::Arc::from(lock_text.as_str()),
    })
}

/// Which of `packages` [`vendor_yarn_berry`] would refuse before its first
/// service call, from one read of the project; see
/// [`super::npm_flavor::preflight_packages`]. The alias advisories the
/// scan raises are the loop's to report, and are dropped here.
pub(crate) async fn preflight_packages(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Result<(), &'static str>> {
    let project = read_project(project_root).await;
    let lock_text = project
        .as_ref()
        .ok()
        .map(|p| std::sync::Arc::clone(&p.lock_text));
    let mut gated = super::npm_common::gate_packages(project, packages, |project, coords| {
        let (name, version) = (coords.name.as_str(), coords.version.as_str());
        let pkg_obj = project
            .pkg
            .as_object()
            .ok_or("vendor_yarn_berry_manifest_unreadable")?;
        resolutions_gate(pkg_obj, name, version)
            .map_err(|o| super::npm_common::refusal_code(&o))?;
        let scan = scan_berry_target(&project.blocks, name, version)
            .map_err(|o| super::npm_common::refusal_code(&o))?;
        target_gate(&scan, name, version)
            .map(drop)
            .map_err(|o| super::npm_common::refusal_code(&o))
    });
    // The loop's step 6 turns "not found" into "not rewritable" when the
    // package's only copies are locked under other names; so does the plan.
    // ("Not found" with alias entries is the alias refusal, left as is.)
    if let Some(lock_text) = lock_text {
        for ((purl, record), gate) in packages.iter().zip(gated.iter_mut()) {
            if *gate != Err("vendor_lock_entry_not_found") {
                continue;
            }
            let Ok(coords) = super::npm_common::guard_coordinates(purl, record) else {
                continue;
            };
            let blocks = scan_blocks_shared(&lock_text);
            let aliased = scan_berry_target(&blocks, &coords.name, &coords.version)
                .is_ok_and(|scan| !scan.alias_keys.is_empty());
            if !aliased
                && super::yarn_copies::other_name_copies(
                    project_root,
                    &lock_text,
                    &coords.name,
                    &coords.version,
                )
                .await
                .iter()
                .any(|c| c.identified)
            {
                *gate = Err("vendor_lock_entry_not_rewritable");
            }
        }
    }
    gated
}

/// Undo one yarn-berry vendored package: restore the recorded lock entry,
/// remove the resolutions entry, and remove the artifact dir.
/// Test-only shorthand — production routes through
/// [`revert_yarn_berry_opts`] (via
/// [`super::npm_flavor::revert_npm_any_opts`]).
#[cfg(test)]
pub async fn revert_yarn_berry(
    entry: &VendorEntry,
    project_root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    revert_yarn_berry_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_yarn_berry`] with full [`RevertOpts`]: `keep_artifact` skips the
/// artifact deletion — and the refusals that exist only to protect it —
/// while the wiring restore runs unchanged.
pub async fn revert_yarn_berry_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let RevertOpts {
        dry_run,
        keep_artifact,
    } = opts;
    // SECURITY: shared fail-closed guard on the tamper-able uuid, before any
    // disk access.
    let uuid_dir_rel = match guard_revert_uuid_dir(&entry.uuid) {
        Ok(d) => d,
        Err(outcome) => return outcome,
    };
    // Nothing to replay (a `repair`-reconstructed entry): the artifact may
    // only be removed when the project provably no longer resolves through
    // it — otherwise refuse, fail-closed, instead of silently bricking
    // installs. Berry resolves through BOTH wired files (the yarn.lock
    // entry AND the package.json resolutions value each carry the uuid dir
    // path), so each is probed independently — a dangling `file:` spec in
    // either fails every subsequent install on the missing tarball. Runs
    // before the dry-run return so a preview never advertises a revert the
    // wet run refuses. Skipped under `keep_artifact`: the refusal exists
    // only to protect the deletion, which a preserve-state revert never
    // performs.
    if !keep_artifact && entry.wiring.is_empty() {
        for wired in [YARN_LOCK, PACKAGE_JSON] {
            if let Some(blocked) = super::npm_lock::guard_unwired_textual_revert(
                project_root,
                &entry.uuid,
                &uuid_dir_rel,
                &[wired],
            )
            .await
            {
                return blocked;
            }
        }
    }
    // A user `yarn patch` over the vendored tarball (#962): restoring the
    // recorded entry under its `patch:` wrapper leaves a lock every
    // `yarn install --immutable` rejects, so refuse before either file is
    // written (and before the dry-run return, so a preview agrees).
    if let Some(wired) = user_patch_wrapping(project_root, &entry.uuid).await {
        let detail = format!(
            "refusing to revert {uuid_dir_rel}: a `patch:` entry from `yarn patch` in {wired} \
             still wraps the vendored tarball, and restoring the registry entry under it would \
             leave a lock `yarn install --immutable` rejects — put the registry range back in \
             place of the `patch:` descriptor in the {PACKAGE_JSON} that declares it, run \
             `yarn install`, re-run `vendor --revert`, then re-run `yarn patch` on the \
             registry version"
        );
        return RevertOutcome {
            success: false,
            warnings: vec![VendorWarning::new(
                "vendor_lock_still_wired_revert_blocked",
                detail.clone(),
            )],
            error: Some(detail),
            kept_artifact: false,
        };
    }
    if dry_run {
        return RevertOutcome::ok();
    }

    let mut outcome = RevertOutcome::ok();

    // SECURITY: per-flavor FILE ALLOWLIST — this backend only ever writes
    // yarn.lock and package.json; a poisoned state.json naming any other
    // path is skipped fail-closed (warned, never read or written).
    let mut lock_recs: Vec<&WiringRecord> = Vec::new();
    let mut pkg_recs: Vec<&WiringRecord> = Vec::new();
    for rec in entry.wiring.iter().rev() {
        match rec.file.as_str() {
            YARN_LOCK => lock_recs.push(rec),
            PACKAGE_JSON => pkg_recs.push(rec),
            other => outcome.warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "ignoring wiring record for file `{other}` outside the yarn-berry \
                     allowlist [\"{YARN_LOCK}\", \"{PACKAGE_JSON}\"]"
                ),
            )),
        }
    }

    // Both files are read, parsed and edited in memory before either is
    // written: a `package.json` that cannot be parsed or edited fails the
    // revert here, with the lock still wired to the `resolutions` entry it
    // pairs with. A missing file is not a failure (its warning is raised
    // where the file's records are handled).
    let lock_path = project_root.join(YARN_LOCK);
    let pkg_path = project_root.join(PACKAGE_JSON);
    let mut pkg_state: Option<(Value, Vec<u8>)> = None;
    let mut pkg_missing = false;
    if !pkg_recs.is_empty() {
        match read_regular_to_bytes(&pkg_path).await {
            Ok(bytes) => match parse_json_manifest(&bytes) {
                Ok(pkg) => pkg_state = Some((pkg, bytes)),
                // Fail-closed: rewriting a manifest we cannot parse risks
                // destroying it.
                Err(e) => {
                    return RevertOutcome::failed(format!(
                        "{PACKAGE_JSON} is not parseable JSON ({e}); nothing was reverted — fix \
                         it and re-run revert"
                    ))
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => pkg_missing = true,
            Err(e) => return RevertOutcome::failed(format!("cannot read {PACKAGE_JSON}: {e}")),
        }
    }

    // yarn.lock fragments (reverse application order).
    let mut lock_out: Option<String> = None;
    if !lock_recs.is_empty() {
        match read_regular_to_string(&lock_path).await {
            Ok(mut text) => {
                let mut changed = false;
                // The checksum spelling the lock uses now, which a yarn
                // upgrade since vendoring may have changed (#759).
                let bare = lock_checksum_spelling(&text);
                let user_routed = user_routed_packages(project_root, &pkg_recs, &entry.uuid).await;
                let restored_of = |kind: &str| -> Vec<String> {
                    lock_recs
                        .iter()
                        .filter(|rec| rec.kind == kind)
                        .filter_map(|rec| rec.original.as_ref())
                        .filter_map(super::yarn_classic_lock::json_to_lines)
                        .map(|lines| lines.join("\n"))
                        .collect()
                };
                let restored_main = restored_of(KIND_LOCK_ENTRY);
                let mut restored_entries = restored_of(KIND_LOCK_ENTRY_PRUNED);
                restored_entries.extend(restored_main.iter().cloned());
                for rec in lock_recs {
                    if rec.kind == KIND_LOCK_ENTRY_PRUNED {
                        changed |= restore_pruned_entry(&mut text, rec, &mut outcome.warnings);
                        continue;
                    }
                    // ALREADY CONVERGED: an earlier pass (`--preserve-state`,
                    // or a revert whose package.json write failed) restored
                    // the entry, re-keyed or respelled as below, so it no
                    // longer equals the recorded original. Not drift.
                    if rec.kind == KIND_LOCK_ENTRY && restored_since(&text, rec) {
                        continue;
                    }
                    changed |= revert_recorded_block(
                        &mut text,
                        rec,
                        &entry.uuid,
                        KIND_LOCK_ENTRY,
                        "lock entry",
                        |lines| berry_field(lines, "resolution"),
                        None,
                        &mut outcome.warnings,
                    );
                }
                if changed {
                    let mut doc = BerryStanzas::parse(&text);
                    let restored: Vec<usize> = (0..doc.stanzas.len())
                        .filter(|&i| restored_entries.contains(&doc.stanzas[i]))
                        .collect();
                    let mut moved = Vec::new();
                    // The recorded entries are what yarn wrote at vendor
                    // time; the lock has moved on since, so each follows
                    // what it declares and spells now (#759). A lock with
                    // mixed line endings is left to the byte splice above:
                    // the stanza view would render it in one style.
                    let declared = declared_descriptors(&doc.stanzas);
                    // What `.yarnrc.yml` declares besides: what a
                    // `catalog:` dependency expands to, and the
                    // `packageExtensions` dependencies (#2935).
                    // A file that is there and cannot be read hides what
                    // it declares: no descriptor is dropped then.
                    let rc_declared = match read_regular_to_string(&project_root.join(YARNRC)).await
                    {
                        Ok(rc) => Some(rc_declared_descriptors(&declared, &doc.stanzas, Some(&rc))),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(BTreeSet::new()),
                        Err(_) => None,
                    };
                    let rekey = Rekey {
                        declared: &declared,
                        rc_declared: rc_declared.as_ref(),
                        user_routed: &user_routed,
                    };
                    let mixed = LineEndings::of(&text) == LineEndings::Mixed;
                    let mut rebased = false;
                    for &i in restored.iter().filter(|_| !mixed) {
                        let main = restored_main.contains(&doc.stanzas[i]);
                        if let Some(stanza) = rebase_restored_entry(
                            &doc.stanzas,
                            i,
                            main.then_some(&rekey),
                            bare,
                            &mut moved,
                            &mut outcome.warnings,
                        ) {
                            doc.stanzas[i] = stanza;
                            rebased = true;
                        }
                    }
                    // The restored entries rejoin any registry entry added
                    // since with the same resolution (#1082).
                    let merged = !crate::formats::yarn::stanzas::merge_same_resolution(
                        &mut doc.stanzas,
                        &restored,
                        &mut moved,
                    )
                    .is_empty();
                    if rebased || merged {
                        text = doc.render(&moved);
                    }
                    lock_out = Some(text);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                outcome.warnings.push(VendorWarning::new(
                    "vendor_lockfile_missing",
                    format!("{YARN_LOCK} is missing; lock fragments cannot be restored"),
                ));
            }
            Err(e) => return RevertOutcome::failed(format!("cannot read {YARN_LOCK}: {e}")),
        }
    }

    // package.json resolutions entries. The emptied table goes only when
    // vendoring created it; an entry recorded before that was tracked
    // keeps the old rule (an emptied table is taken for vendor residue).
    let created_resolutions = entry
        .pnpm
        .as_ref()
        .is_none_or(|meta| meta.created_overrides_table);
    let mut pkg_out: Option<Vec<u8>> = None;
    if let Some((mut pkg, bytes)) = pkg_state {
        let mut changed = false;
        for rec in &pkg_recs {
            revert_resolution_record(
                &mut pkg,
                rec,
                &entry.uuid,
                created_resolutions,
                &mut changed,
                &mut outcome.warnings,
            );
        }
        if changed {
            // The entry comes out as a span edit, the inverse of the one
            // vendoring made, so the restore lands on the pre-vendor bytes.
            match splice_manifest(PACKAGE_JSON, &bytes, &pkg) {
                Ok(out) => pkg_out = Some(out),
                Err(why) => return RevertOutcome::failed(format!("{why}; nothing was reverted")),
            }
        }
    }
    if pkg_missing {
        outcome.warnings.push(VendorWarning::new(
            "vendor_lockfile_missing",
            format!("{PACKAGE_JSON} is missing; the resolutions entry cannot be removed"),
        ));
    }

    // Writes, lock first.
    if let Some(text) = lock_out {
        forget_block_scans();
        if let Err(e) = atomic_write_bytes_preserving_mode(&lock_path, text.as_bytes()).await {
            return RevertOutcome::failed(format!("cannot write {YARN_LOCK}: {e}"));
        }
    }
    if let Some(bytes) = pkg_out {
        PKG_JSON_MEMO.invalidate();
        if let Err(e) = atomic_write_bytes_preserving_mode(&pkg_path, &bytes).await {
            return RevertOutcome::failed(format!("cannot write {PACKAGE_JSON}: {e}"));
        }
    }

    // The artifact goes only once neither wired file resolves through it:
    // a fragment left alone or vanished keeps it while one still names it,
    // and a lock entry or resolutions value the wiring never recorded
    // (hand-copied or re-keyed since vendoring) refuses the deletion. See
    // [`KeepPolicy::NpmFamily`].
    let policy = KeepPolicy::NpmFamily {
        locks: &[YARN_LOCK, PACKAGE_JSON],
        wired: &[YARN_LOCK, PACKAGE_JSON],
        uuid: &entry.uuid,
    };
    revert::finish(outcome, project_root, &uuid_dir_rel, opts, policy).await
}

// ───────────────────────────── revert internals ─────────────────────────────

/// The first wired file (yarn.lock, then package.json) in which a user
/// `patch:` reference wraps the vendored artifact of `uuid` (#962). An
/// unreadable or missing file wraps nothing here: the wired revert's own
/// reads report it.
async fn user_patch_wrapping(project_root: &Path, uuid: &str) -> Option<&'static str> {
    let needle = uuid.to_ascii_lowercase();
    for wired in [YARN_LOCK, PACKAGE_JSON] {
        let Ok(text) = read_regular_to_string(&project_root.join(wired)).await else {
            continue;
        };
        if crate::formats::yarn::patterns::user_patch_sources(&text)
            .iter()
            .any(|source| source.to_ascii_lowercase().contains(&needle))
        {
            return Some(wired);
        }
    }
    None
}

/// Put back an entry vendoring pruned (see [`KIND_LOCK_ENTRY_PRUNED`]):
/// the rewritten shared entry returns to its original lines, a removed one
/// is inserted where yarn sorts it. Already restored is silent; anything
/// else (the entry was re-resolved since) is left alone with a warning —
/// the user's lock, not the artifact, is at stake, so it is not drift.
fn restore_pruned_entry(
    text: &mut String,
    rec: &WiringRecord,
    warnings: &mut Vec<VendorWarning>,
) -> bool {
    let Some(original) = rec
        .original
        .as_ref()
        .and_then(super::yarn_classic_lock::json_to_lines)
        .map(|lines| lines.join("\n"))
    else {
        return false;
    };
    let new = rec
        .new
        .as_ref()
        .and_then(super::yarn_classic_lock::json_to_lines)
        .map(|lines| lines.join("\n"));
    let mut doc = BerryStanzas::parse(text);
    // Restored by an earlier pass, perhaps respelled (#759).
    let neutral = checksum_spelling_neutral(&original);
    if doc
        .stanzas
        .iter()
        .any(|s| checksum_spelling_neutral(s) == neutral)
    {
        return false;
    }
    let Some(key) = stanza_key(&original).map(str::to_string) else {
        return false;
    };
    let patterns = split_berry_key_patterns(&key);
    let live = |s: &String| {
        stanza_key(s).is_some_and(|k| {
            split_berry_key_patterns(k)
                .iter()
                .any(|p| patterns.contains(p))
        })
    };
    match new {
        Some(new) => match doc.stanzas.iter().position(|s| *s == new) {
            Some(at) => doc.stanzas[at] = original,
            None => {
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_pruned_kept",
                    format!(
                        "lock entry `{key}` changed since vendoring dropped a descriptor \
                         from it; left alone (run `yarn install` if it is incomplete)"
                    ),
                ));
                return false;
            }
        },
        None if doc.stanzas.iter().any(live) => {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_pruned_kept",
                format!(
                    "lock entry `{key}`, which vendoring dropped, was re-added since; \
                     left alone"
                ),
            ));
            return false;
        }
        None => doc.stanzas.push(original),
    }
    *text = doc.render(&[key]);
    true
}

/// Remove our resolutions entry iff the live value still points into our
/// uuid dir; drop the `resolutions` table when that leaves it empty and
/// vendoring created it (`created_table`) — an empty table the user
/// already had stays theirs.
fn revert_resolution_record(
    pkg: &mut Value,
    rec: &WiringRecord,
    entry_uuid: &str,
    created_table: bool,
    changed: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some(key) = rec.key.as_deref() else {
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("wiring record in {} has no key; left alone", rec.file),
        ));
        return;
    };
    if rec.kind != KIND_RESOLUTION {
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("unknown wiring kind `{}` for `{key}`; left alone", rec.kind),
        ));
        return;
    }
    let Some(obj) = pkg.as_object_mut() else {
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("{PACKAGE_JSON} root is not an object; resolutions entry left alone"),
        ));
        return;
    };
    let Some(res_obj) = obj.get_mut("resolutions").and_then(Value::as_object_mut) else {
        // ALREADY CONVERGED: for an Added entry (no recorded original) the
        // reverted state IS "no resolutions entry" — an earlier partial
        // revert already removed it (dropping the then-empty table). Not
        // drift: stay silent so the drift-skip keep gate can converge.
        if rec.original.is_none() {
            return;
        }
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("resolutions entry `{key}` no longer exists; nothing to remove"),
        ));
        return;
    };
    let live = res_obj.get(key).and_then(Value::as_str);
    let Some(live) = live else {
        // ALREADY CONVERGED (same as the missing-table case above): our
        // Added entry is already gone.
        if rec.original.is_none() {
            return;
        }
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("resolutions entry `{key}` no longer exists; nothing to remove"),
        ));
        return;
    };
    // ALREADY CONVERGED: a takeover entry already restored to the user's
    // recorded pin. Not drift.
    if rec.original.as_ref().and_then(Value::as_str) == Some(live) {
        return;
    }
    let ours = parse_vendor_path(live).is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid);
    if !ours {
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("resolutions entry `{key}` was changed since vendoring; left alone"),
        ));
        return;
    }
    // A takeover recorded the user's pinned value: restore it in place
    // (the key and table stay). Otherwise remove our entry.
    if let Some(orig) = rec.original.as_ref().and_then(Value::as_str) {
        res_obj.insert(key.to_string(), Value::String(orig.to_string()));
        *changed = true;
        return;
    }
    res_obj.shift_remove(key);
    if res_obj.is_empty() && created_table {
        obj.shift_remove("resolutions");
    }
    *changed = true;
}

// ───────────────────────────── vendor internals ─────────────────────────────

/// [`berry_gates::check_line_endings`] as this backend's refusal. A
/// uniformly CRLF or LF file is spliced (yarn.lock) or re-serialized
/// (package.json) in its own ending; `yarn install` normalizes a mixed one,
/// after which vendoring proceeds.
fn refuse_mixed_line_endings(file: &'static str, text: &str) -> Option<VendorOutcome> {
    berry_gates::check_line_endings(file, text)
        .err()
        .map(gate_refusal)
}

/// [`berry_gates::check_cache_key`] as this backend's refusal.
fn refuse_unsupported_cache(lock_text: &str) -> Option<VendorOutcome> {
    berry_gates::check_cache_key(lock_text)
        .err()
        .map(gate_refusal)
}

/// [`berry_gates::check_yarnrc`] over the project's `.yarnrc.yml`: any
/// compressionLevel but 0 changes berry's cache checksums, and an
/// unreadable file cannot be verified.
async fn refuse_unsupported_compression(project_root: &Path) -> Option<VendorOutcome> {
    let read = read_regular_to_string(&project_root.join(YARNRC)).await;
    let error;
    let yarnrc = match &read {
        Ok(rc) => Yarnrc::Text(rc),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Yarnrc::Absent,
        Err(e) => {
            error = e.to_string();
            Yarnrc::Unreadable(&error)
        }
    };
    berry_gates::check_yarnrc(yarnrc).err().map(gate_refusal)
}

/// A shared project gate as this backend's refusal: the
/// `vendor_yarn_berry_*` code, and `vendor_lockfile_version_unsupported`
/// for a lock that is not berry at all.
fn gate_refusal(gate: BerryGate) -> VendorOutcome {
    let code = match (&gate, gate.code_suffix()) {
        (BerryGate::NoMetadata, _) => "vendor_lockfile_version_unsupported",
        (_, "mixed_line_endings") => "vendor_yarn_berry_mixed_line_endings",
        _ => "vendor_yarn_berry_cache_unsupported",
    };
    refused(code, gate.detail())
}

/// The project-level refusals a vendored run raises for a yarn berry
/// project before any write, whatever the purl: a configured Plug'n'Play
/// linker (`nodeLinker: pnp`, or unset — berry's default — even before any
/// `.pnp.*` loader exists, #539; `vendor_npm_any`'s forward-vendoring
/// probe, checked first as it is there), then [`vendor_yarn_berry`]'s
/// mixed line endings in yarn.lock or package.json, an unsupported
/// `cacheKey`, a non-zero `.yarnrc.yml` `compressionLevel`. `None` unless
/// the project's npm flavor is yarn berry (the probe `vendor_npm_any`
/// routes on) and every gate passes.
///
/// For the hosted→vendored mode takeover (`vendor`, `scan`/`get --mode
/// vendored` over a hosted-redirected purl): the takeover reverts the
/// hosted lock edits and drops the redirect-ledger record BEFORE this
/// backend runs, and a hosted revert keeps a mixed lock mixed — so without
/// this preflight a refusal here would land after the hosted redirect was
/// gone, leaving the package unpatched in both modes. Returns `(code, detail)`,
/// exactly the refusal the backend would raise.
pub async fn yarn_berry_vendor_preflight(project_root: &Path) -> Option<(&'static str, String)> {
    use super::npm_flavor::{detect_npm_lock_flavor, detect_vendorable_npm_flavor, NpmLockFlavor};
    if !matches!(
        detect_npm_lock_flavor(project_root).await,
        Ok((NpmLockFlavor::YarnBerry, _))
    ) {
        return None;
    }
    // A lock-only PnP project passes the read-only probe above (no loader
    // yet), but `vendor_npm_any` refuses it: the takeover must refuse
    // before it restores the hosted pin.
    if let Err(refusal) = detect_vendorable_npm_flavor(project_root).await {
        return Some(refusal);
    }
    let into_pair = |outcome: VendorOutcome| match outcome {
        VendorOutcome::Refused { code, detail } => Some((code, detail)),
        _ => None,
    };
    // An unreadable file is left to the backend's own refusal.
    let lock_text = read_yarn_lock(project_root).await.ok()?;
    if let Some(outcome) = refuse_mixed_line_endings(YARN_LOCK, &lock_text) {
        return into_pair(outcome);
    }
    if let Some(outcome) = refuse_unsupported_cache(&lock_text) {
        return into_pair(outcome);
    }
    if let Some(outcome) = refuse_unsupported_compression(project_root).await {
        return into_pair(outcome);
    }
    let pkg_bytes = read_regular_to_bytes(&project_root.join(PACKAGE_JSON))
        .await
        .ok()?;
    refuse_mixed_line_endings(PACKAGE_JSON, &String::from_utf8_lossy(&pkg_bytes))
        .and_then(into_pair)
}

/// The per-package twin of [`yarn_berry_vendor_preflight`] for the
/// hosted→vendored takeover: the backend's `resolutions` conflict gate and
/// its lock-entry gates for `purl` (another version of the name, a
/// non-npm protocol, a mixed-descriptor or duplicate entry). Evaluated on
/// the files as the takeover's restore of `pin` will leave them — a dry-run
/// [`restore_upstream`] supplies the restored `package.json` / `yarn.lock`
/// text, so hosted wiring socket-patch itself wrote (a lock rewrite, or a
/// Socket-owned `resolutions` pin) is never mistaken for a user override.
/// Returns `(code, detail)`, exactly the refusal the backend would raise
/// after the restore; `None` when it would not refuse, when the restore
/// itself would refuse (the takeover reports that), or when the files are
/// unreadable (which the backend reports itself).
///
/// [`restore_upstream`]: crate::patch::redirect::upstream::restore_upstream
pub async fn yarn_berry_vendor_target_preflight(
    project_root: &Path,
    purl: &str,
    pin: &crate::patch::redirect::upstream::HostedPin,
    opts: &crate::patch::redirect::upstream::RestoreOptions,
) -> Option<(&'static str, String)> {
    use super::npm_flavor::{detect_npm_lock_flavor, NpmLockFlavor};
    use crate::patch::redirect::upstream::{restore_upstream, RestoreOptions};
    if !matches!(
        detect_npm_lock_flavor(project_root).await,
        Ok((NpmLockFlavor::YarnBerry, _))
    ) {
        return None;
    }
    let (name, version) = super::npm_common::parse_npm_purl(purl)?;
    let dry = RestoreOptions {
        dry_run: true,
        ..opts.clone()
    };
    let restore = restore_upstream(project_root, std::slice::from_ref(pin), &dry).await;
    if restore.refused().next().is_some() {
        return None;
    }
    let pkg_bytes = match restore.staged_text.get(PACKAGE_JSON) {
        Some(Some(text)) => text.clone().into_bytes(),
        Some(None) => return None,
        None => read_regular_to_bytes(&project_root.join(PACKAGE_JSON))
            .await
            .ok()?,
    };
    let pkg = parse_json_manifest(&pkg_bytes).ok()?;
    if let Err(outcome) = resolutions_gate(pkg.as_object()?, &name, &version) {
        if let VendorOutcome::Refused { code, detail } = *outcome {
            return Some((code, detail));
        }
    }
    let lock_text = match restore.staged_text.get(YARN_LOCK) {
        Some(Some(text)) => text.clone(),
        Some(None) => return None,
        None => read_yarn_lock(project_root).await.ok()?,
    };
    match scan_berry_target(&scan_blocks(&lock_text), &name, &version).map_err(|o| *o) {
        Err(VendorOutcome::Refused { code, detail }) => Some((code, detail)),
        _ => None,
    }
}

/// Commit the pair in contract order — package.json first, yarn.lock second
/// — unwinding package.json to its original bytes when the lock write fails
/// (a resolutions entry without its lock counterpart would let a plain
/// `yarn install` silently re-resolve around the patch).
async fn commit_pair(
    project_root: &Path,
    new_pkg: &[u8],
    orig_pkg: &[u8],
    new_lock: &[u8],
) -> Result<(), String> {
    let pkg_path = project_root.join(PACKAGE_JSON);
    // Dropped before the first write, so a torn one leaves nothing behind.
    PKG_JSON_MEMO.invalidate();
    forget_block_scans();
    atomic_write_bytes_preserving_mode(&pkg_path, new_pkg)
        .await
        .map_err(|e| format!("cannot write {PACKAGE_JSON}: {e}"))?;
    if let Err(e) =
        atomic_write_bytes_preserving_mode(&project_root.join(YARN_LOCK), new_lock).await
    {
        return match atomic_write_bytes_preserving_mode(&pkg_path, orig_pkg).await {
            Ok(()) => Err(format!(
                "cannot write {YARN_LOCK}: {e} ({PACKAGE_JSON} restored)"
            )),
            Err(e2) => Err(format!(
                "cannot write {YARN_LOCK}: {e} — and restoring {PACKAGE_JSON} failed too: \
                 {e2}; restore {PACKAGE_JSON} from version control"
            )),
        };
    }
    Ok(())
}

/// The result of [`scan_berry_target`]: the one replaceable entry (when
/// present) plus every alias-descriptor entry a bare-name resolutions entry
/// cannot reach.
struct BerryTargetScan {
    /// `(index into blocks, is_ours)`, where `is_ours` means the entry is
    /// already one of our `file:` entries (stale uuid or current).
    target: Option<(usize, bool)>,
    /// Lock keys of `alias@npm:<name>@…` entries resolving the patched
    /// version — semantically out of reach for a name-keyed resolutions
    /// entry, so the caller must surface them instead of silently skipping.
    alias_keys: Vec<String>,
}

/// A lock key as a refusal quotes it. Berry keys a git or tarball
/// dependency by its URL, userinfo included, and the gate holds that key
/// as a value: it is redacted as one here ([`redact_url`], which cuts each
/// authority's userinfo up to its last `@`). [`refused`] redacts the URLs
/// of the finished sentence, but must guess there where a URL ends, and a
/// password can hold a character it stops at (`|`, a space).
fn shown_key(key: &str) -> std::borrow::Cow<'_, str> {
    if !key.contains("://") {
        return key.into();
    }
    // Yarn wraps a key in one quote pair; left on, the closing quote would
    // read as the end of a secret query value and be cut with it.
    match key.strip_prefix('"').and_then(|k| k.strip_suffix('"')) {
        Some(inner) => format!("\"{}\"", redact_url(inner)).into(),
        None => redact_url(key),
    }
}

/// Find the one replaceable entry for `name@version` — refusing fail-closed
/// on anything a bare-name resolutions entry would also move (other versions
/// of the name, non-npm protocols, ambiguous duplicates) — and collect the
/// npm-alias descriptor entries of the same package that vendoring can never
/// rewire.
fn scan_berry_target(
    blocks: &[LockBlock],
    name: &str,
    version: &str,
) -> Result<BerryTargetScan, Box<VendorOutcome>> {
    // A lock key holds the URL of a git or tarball dependency, userinfo
    // included: every refusal that quotes one is built redacted, over the
    // key already redacted as a value ([`shown_key`]).
    let conflict = |detail: String| Err(Box::new(refused("vendor_override_conflict", detail)));
    let mut found: Vec<(usize, bool)> = Vec::new();
    let mut alias_keys: Vec<String> = Vec::new();
    for (idx, block) in blocks.iter().enumerate() {
        if block.key == "__metadata" {
            continue;
        }
        let patterns = split_berry_key_patterns(&block.key);
        let parsed: Vec<(&str, &str)> = patterns.iter().filter_map(|p| split_pattern(p)).collect();
        if parsed.len() != patterns.len() || parsed.is_empty() {
            continue; // not a descriptor key we understand; not ours to touch
        }
        if !parsed.iter().any(|(n, _)| *n == name) {
            // `alias@npm:<name>@…` descriptors carry the real name inside
            // the range; a name-keyed resolutions entry cannot move them.
            if berry_field(&block.lines, "version") == Some(version)
                && patterns.iter().any(|p| pattern_real_name(p) == Some(name))
            {
                alias_keys.push(block.key.clone());
            }
            continue;
        }
        if !parsed.iter().all(|(n, _)| *n == name) {
            return conflict(format!(
                "lock entry `{}` mixes `{name}` with other descriptors; refusing the \
                 ambiguous rewrite",
                shown_key(&block.key)
            ));
        }
        if parsed.iter().all(|(_, r)| r.starts_with("npm:")) {
            let v = berry_field(&block.lines, "version").unwrap_or("");
            if v == version {
                found.push((idx, false));
            } else {
                // SECURITY/CORRECTNESS: resolutions selectors are name-keyed;
                // ours would force-move this OTHER version too on the next
                // install — refuse rather than silently change versions.
                return conflict(format!(
                    "yarn.lock also resolves {name}@{v} (`{}`); the name-keyed \
                     resolutions entry vendoring writes would move that version too — \
                     refusing",
                    shown_key(&block.key)
                ));
            }
        } else if parsed
            .iter()
            .all(|(_, r)| parse_vendor_path(r).is_some_and(|p| p.eco == "npm"))
        {
            found.push((idx, true));
        } else {
            return conflict(format!(
                "lock entry `{}` resolves {name} through a protocol vendor cannot own \
                 (workspace:/patch:/portal:/link:, or a file: outside .socket/vendor) — \
                 refusing",
                shown_key(&block.key)
            ));
        }
    }
    if found.len() > 1 {
        return conflict(format!(
            "multiple yarn.lock entries resolve {name}@{version}; refusing the \
             ambiguous rewrite"
        ));
    }
    Ok(BerryTargetScan {
        target: found.into_iter().next(),
        alias_keys,
    })
}

/// Whether `lock_text` spells its entries' `checksum:` values as BARE hex.
///
/// yarn 4.0.x writes the bare sha512 hex even at cacheKey `10c0`; yarn 4.1+
/// prefixes the cache key (`10c0/<hex>`). Both are the digest of the same
/// cache zip, but a `--immutable` install treats a respelled checksum as a
/// lockfile modification (YN0028: "The lockfile would have been modified by
/// this install") — so an entry Socket writes (the vendored `file:` entry,
/// the hosted tarball-locator rewrite) must follow the lock's own spelling or
/// every CI install of a yarn 4.0.x project fails. A lock with no checksum
/// at all keeps the prefixed form (every yarn since 4.1).
pub(crate) fn lock_spells_bare_checksums(lock_text: &str) -> bool {
    lock_checksum_spelling(lock_text) == Some(true)
}

/// How `lock_text` spells its checksums: `Some(true)` bare, `Some(false)`
/// prefixed (see [`lock_spells_bare_checksums`]), `None` when it holds no
/// checksum to tell by.
fn lock_checksum_spelling(lock_text: &str) -> Option<bool> {
    let mut saw_bare = false;
    for line in lock_text.lines() {
        let Some(value) = line.strip_prefix("  checksum:") else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        if value.contains('/') {
            return Some(false);
        }
        saw_bare |= !value.is_empty();
    }
    saw_bare.then_some(true)
}

/// `checksum` (the recipe's `10c0/<hex>`) spelled the way `lock_text`
/// spells its checksums (see [`lock_spells_bare_checksums`]).
pub(crate) fn checksum_in_lock_spelling(lock_text: &str, checksum: &str) -> String {
    spell_checksum(checksum, lock_spells_bare_checksums(lock_text))
}

/// `checksum`, in either spelling, as `<hex>` when `bare` and as
/// `10c0/<hex>` otherwise.
fn spell_checksum(checksum: &str, bare: bool) -> String {
    match checksum.split_once('/') {
        Some((_, hex)) if bare => hex.to_string(),
        None if !bare => format!("{SUPPORTED_CACHE_KEY}/{checksum}"),
        _ => checksum.to_string(),
    }
}

/// `stanza` with its `checksum:` prefixed, so two spellings of one entry
/// compare equal.
fn checksum_spelling_neutral(stanza: &str) -> String {
    let lines = stanza_lines(stanza);
    berry_field(&lines, "checksum")
        .and_then(|c| {
            let line = format!("  checksum: {}", spell_checksum(c, false));
            with_body_field(&lines, "checksum", &line)
        })
        .map_or_else(|| stanza.to_string(), |lines| lines.join("\n"))
}

/// Whether an earlier revert pass already restored `rec`'s entry: the
/// vendored key is gone and an entry resolves where the recorded original
/// did.
fn restored_since(text: &str, rec: &WiringRecord) -> bool {
    let Some(original) = rec
        .original
        .as_ref()
        .and_then(super::yarn_classic_lock::json_to_lines)
    else {
        return false;
    };
    let Some(resolution) = berry_field(&original, "resolution") else {
        return false;
    };
    let doc = BerryStanzas::parse(text);
    let key_live = doc
        .stanzas
        .iter()
        .any(|s| stanza_key(s).is_some() && stanza_key(s) == rec.key.as_deref());
    !key_live
        && doc
            .stanzas
            .iter()
            .any(|s| berry_field(&stanza_lines(s), "resolution") == Some(resolution))
}

/// The packages a user `resolutions` selector routes (see
/// [`Rekey::user_routed`]): a pin vendoring took over (its record keeps
/// the user's value), and any selector in the root `package.json` that is
/// not this entry's own vendored pin. An unreadable manifest names none.
async fn user_routed_packages(
    project_root: &Path,
    pkg_recs: &[&WiringRecord],
    entry_uuid: &str,
) -> BTreeSet<String> {
    use crate::formats::yarn::patterns::resolution_selector_target;
    let mut names: BTreeSet<String> = pkg_recs
        .iter()
        .filter(|rec| rec.original.is_some())
        .filter_map(|rec| resolution_selector_target(rec.key.as_deref()?))
        .map(str::to_string)
        .collect();
    let pkg = read_regular_to_bytes(&project_root.join(PACKAGE_JSON))
        .await
        .ok()
        .and_then(|bytes| parse_json_manifest(&bytes).ok());
    let table = pkg
        .as_ref()
        .and_then(|p| p.get("resolutions"))
        .and_then(Value::as_object);
    for (selector, value) in table.into_iter().flatten() {
        let ours = value
            .as_str()
            .and_then(parse_vendor_path)
            .is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid);
        if let Some(target) = resolution_selector_target(selector).filter(|_| !ours) {
            names.insert(target.to_string());
        }
    }
    names
}

/// A pre-vendor entry the revert put back (`stanzas[idx]`), re-derived
/// from the live lock (#759), or `None` when it already matches it:
///
/// - its `checksum:` in the lock's current spelling (`bare`, read before
///   the restore; `None` when the lock showed none): a yarn 4.0.x lock
///   upgraded to 4.1+ since vendoring respells every checksum
///   `10c0/<hex>`;
/// - with `rekey`, its key: the package's
///   registry descriptors the lock still declares, plus any added since
///   vendoring (the `resolutions` pin routed them to the vendored entry,
///   so none has an entry of its own) that its version satisfies. A
///   descriptor it does not satisfy needs an entry only `yarn install`
///   can resolve, which is warned about. Yarn keys an entry by exactly
///   the descriptors resolved to it, and `--immutable` rejects any other
///   key (YN0028).
fn rebase_restored_entry(
    stanzas: &[String],
    idx: usize,
    rekey: Option<&Rekey<'_>>,
    bare: Option<bool>,
    moved: &mut Vec<String>,
    warnings: &mut Vec<VendorWarning>,
) -> Option<String> {
    let mut lines = stanza_lines(&stanzas[idx]);
    let mut changed = false;

    if let (Some(checksum), Some(bare)) = (berry_field(&lines, "checksum"), bare) {
        let spelled = spell_checksum(checksum, bare);
        if spelled != checksum {
            if let Some(respelled) =
                with_body_field(&lines, "checksum", &format!("  checksum: {spelled}"))
            {
                lines = respelled;
                changed = true;
            }
        }
    }

    if let Some(rekey) = rekey {
        if let Some(key) = rekeyed(stanzas, idx, &lines, rekey, warnings) {
            lines[0] = format!("{key}:");
            moved.push(key);
            changed = true;
        }
    }

    changed.then(|| lines.join("\n"))
}

/// What [`rekeyed`] reads besides the lock.
struct Rekey<'a> {
    /// [`declared_descriptors`] of the restored lock.
    declared: &'a BTreeSet<String>,
    /// [`rc_declared_descriptors`]: descriptors `.yarnrc.yml` declares,
    /// which stay in a key that carries them. `None` when the file is
    /// there and cannot be read: every descriptor stays.
    rc_declared: Option<&'a BTreeSet<String>>,
    /// Packages a `resolutions` selector of the user's routes (one still
    /// in `package.json`, or a pin vendoring took over and the revert puts
    /// back): yarn keys their entry by the selector's range, which no
    /// dependency map declares, so the recorded key stands.
    user_routed: &'a BTreeSet<String>,
}

/// The key [`rebase_restored_entry`] gives a restored entry, or `None` to
/// keep the recorded one.
fn rekeyed(
    stanzas: &[String],
    idx: usize,
    lines: &[String],
    rekey: &Rekey<'_>,
    warnings: &mut Vec<VendorWarning>,
) -> Option<String> {
    let declared = rekey.declared;
    let recorded = stanza_key(&stanzas[idx])?;
    let patterns = split_berry_key_patterns(recorded);
    let version = berry_field(lines, "version")?;
    let mut names = patterns
        .iter()
        .filter_map(|p| split_pattern(p).map(|(n, _)| n));
    let name = names.next()?;
    if names.any(|n| n != name) || rekey.user_routed.contains(name) {
        return None;
    }
    // The package's plain registry descriptors (`name@npm:range`) the lock
    // declares, in yarn 4's key spelling whatever the dependency map's.
    let live: BTreeSet<String> = declared
        .iter()
        .filter_map(|d| {
            let (n, range) = split_pattern(d)?;
            let range = range.strip_prefix("npm:").unwrap_or(range);
            (n == name && plain_npm_range(range)).then(|| format!("{name}@npm:{range}"))
        })
        .collect();
    // A lock that declares none of them (a spelling not read here) keeps
    // the recorded key, as before.
    if live.is_empty() {
        return None;
    }
    let registry = |p: &str| {
        split_pattern(p).is_some_and(|(_, r)| r.strip_prefix("npm:").is_some_and(plain_npm_range))
    };
    let keyed_elsewhere: BTreeSet<String> = stanzas
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != idx)
        .filter_map(|(_, s)| stanza_key(s))
        .flat_map(split_berry_key_patterns)
        .collect();
    let mut key: Vec<String> = patterns
        .iter()
        .filter(|p| {
            !registry(p)
                || descriptor_declared(declared, p)
                || rekey
                    .rc_declared
                    .is_none_or(|rc| descriptor_declared(rc, p))
        })
        .cloned()
        .collect();
    for descriptor in &live {
        if key.contains(descriptor) || keyed_elsewhere.contains(descriptor) {
            continue;
        }
        let range = &descriptor[name.len() + "@npm:".len()..];
        if npm_range_admits(range, version) == Some(true) {
            key.push(descriptor.clone());
        } else {
            warnings.push(VendorWarning::new(
                "vendor_lock_descriptor_unlocked",
                format!(
                    "`{descriptor}` was added while {name} was vendored, and the restored \
                     {name}@{version} does not satisfy it (or its range could not be read), \
                     so it has no {YARN_LOCK} entry; run `yarn install` and commit {YARN_LOCK}"
                ),
            ));
        }
    }
    if !key.iter().any(|p| registry(p)) {
        return None;
    }
    key.sort();
    key.dedup();
    (key != patterns).then(|| format!("\"{}\"", key.join(", ")))
}

/// Whether `range` is a plain npm semver range (no protocol, alias, path,
/// URL or git spec), the kind yarn resolves against the registry.
fn plain_npm_range(range: &str) -> bool {
    !range.contains([':', '@', '/', '#'])
}

/// The root workspace's name: the lock's single-pattern `<name>@workspace:.`
/// entry (the key + resolution of our file: entry embed it).
fn root_workspace_name(blocks: &[LockBlock]) -> Option<String> {
    for block in blocks {
        if let [single] = split_berry_key_patterns(&block.key).as_slice() {
            if let Some(name) = single.strip_suffix("@workspace:.") {
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{ApplyResult, VerifyStatus};
    use serde_json::json;
    use std::collections::HashMap;
    use std::path::PathBuf;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
    const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";

    /// Verbatim `package.json` of the B3 fixture (a real yarn 4.12.0
    /// project with a vendored resolution), before vendoring.
    const B3_BEFORE_PKG: &str = r#"{
  "name": "vendor-spike",
  "version": "1.0.0",
  "packageManager": "yarn@4.12.0",
  "dependencies": {
    "left-pad": "1.3.0"
  }
}
"#;

    /// Verbatim B3 `package.json` after vendoring.
    const B3_AFTER_PKG: &str = r#"{
  "name": "vendor-spike",
  "version": "1.0.0",
  "packageManager": "yarn@4.12.0",
  "dependencies": {
    "left-pad": "1.3.0"
  },
  "resolutions": {
    "left-pad": "file:./.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz"
  }
}
"#;

    /// Verbatim B3 `yarn.lock` before vendoring (yarn 4.12.0).
    const B3_BEFORE_LOCK: &str = r#"# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

"left-pad@npm:1.3.0":
  version: 1.3.0
  resolution: "left-pad@npm:1.3.0"
  checksum: 10c0/3fb59c76e281a2f5c810ad71dbbb8eba8b10c6cf94733dc7f27b8c516a5376cacea53543e76f6ae477d866c8954b27f1e15ca349424c2542474eb5bb1d2b6955
  languageName: node
  linkType: hard

"vendor-spike@workspace:.":
  version: 0.0.0-use.local
  resolution: "vendor-spike@workspace:."
  dependencies:
    left-pad: "npm:1.3.0"
  languageName: unknown
  linkType: soft
"#;

    /// Verbatim B3 `yarn.lock` after vendoring (yarn-emitted).
    const B3_AFTER_LOCK: &str = r#"# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

"left-pad@file:./.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz::locator=vendor-spike%40workspace%3A.":
  version: 1.3.0
  resolution: "left-pad@file:./.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz#./.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz::hash=39ea9b&locator=vendor-spike%40workspace%3A."
  checksum: 10c0/7785879d9a7dc9bee6730ec55926a0ab9ed6bfe0eaee0cbcbcf00841d42488fddda51265c73eeddd54c5deca87d131e846ff66d27d890ef73f12720b458d7ca3
  languageName: node
  linkType: hard

"vendor-spike@workspace:.":
  version: 0.0.0-use.local
  resolution: "vendor-spike@workspace:."
  dependencies:
    left-pad: "npm:1.3.0"
  languageName: unknown
  linkType: soft
"#;

    /// The captured tarball's hash constants inside the after-lock fixture; the
    /// tests substitute the recomputed hashes of the tarball this build
    /// packs (everything else must match byte-for-byte).
    const SPIKE_HASH6: &str = "39ea9b";
    const SPIKE_CHECKSUM: &str = "10c0/7785879d9a7dc9bee6730ec55926a0ab9ed6bfe0eaee0cbcbcf00841d42488fddda51265c73eeddd54c5deca87d131e846ff66d27d890ef73f12720b458d7ca3";

    const YARNRC_DEFAULT: &str =
        "nodeLinker: node-modules\nenableGlobalCache: true\nenableTelemetry: false\n";

    fn spike_after_lock(hash6: &str, checksum: &str) -> String {
        B3_AFTER_LOCK
            .replace(
                &format!("::hash={SPIKE_HASH6}&"),
                &format!("::hash={hash6}&"),
            )
            .replace(SPIKE_CHECKSUM, checksum)
    }

    struct Fixture {
        tmp: tempfile::TempDir,
        record: PatchRecord,
        pkg_bytes: Vec<u8>,
        lock_bytes: Vec<u8>,
    }

    impl Fixture {
        fn root(&self) -> &Path {
            self.tmp.path()
        }

        fn installed(&self) -> PathBuf {
            self.root().join("node_modules/left-pad")
        }

        fn lock_path(&self) -> PathBuf {
            self.root().join(YARN_LOCK)
        }

        fn pkg_path(&self) -> PathBuf {
            self.root().join(PACKAGE_JSON)
        }

        fn tgz_path(&self) -> PathBuf {
            self.root()
                .join(format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"))
        }

        /// (hash6, full `10c0/<hex>` checksum) of the packed tarball.
        async fn packed_berry_facts(&self) -> (String, String) {
            let tgz = tokio::fs::read(self.tgz_path()).await.unwrap();
            let hash6 = hex::encode(Sha512::digest(&tgz))[..6].to_string();
            let checksum = berry_cache_checksum_10c0(&tgz, "left-pad").unwrap();
            (hash6, checksum)
        }

        async fn vendor(&self, dry_run: bool) -> VendorOutcome {
            let blobs = self.root().join(".socket/blobs");
            let sources = PatchSources::blobs_only(&blobs);
            crate::vendor::test_support::vendor_yarn_berry(
                "pkg:npm/left-pad@1.3.0",
                &self.installed(),
                self.root(),
                &self.record,
                &sources,
                "2026-06-09T00:00:00Z",
                dry_run,
                false,
                None,
            )
            .await
        }

        async fn assert_untouched(&self) {
            assert_eq!(
                tokio::fs::read(self.pkg_path()).await.unwrap(),
                self.pkg_bytes
            );
            assert_eq!(
                tokio::fs::read(self.lock_path()).await.unwrap(),
                self.lock_bytes
            );
            assert!(!self.root().join(".socket/vendor").exists());
        }
    }

    // ── source-flip / outage idempotence (vendor::test_support::npm_flip_suite) ──

    impl crate::vendor::test_support::FlipFixture for Fixture {
        fn flip_root(&self) -> &Path {
            self.root()
        }
        fn flip_key(&self) -> String {
            "pkg:npm/left-pad@1.3.0".to_string()
        }
        fn flip_uuid(&self) -> String {
            self.record.uuid.clone()
        }
        fn flip_artifact_rel(&self) -> String {
            format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")
        }
        fn flip_files(&self) -> Vec<String> {
            vec![
                PACKAGE_JSON.to_string(),
                YARN_LOCK.to_string(),
                YARNRC.to_string(),
            ]
        }
    }

    async fn flip_run(
        fx: &Fixture,
        cfg: Option<&crate::vendor::VendorServiceConfig>,
    ) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        crate::vendor::test_support::vendor_yarn_berry(
            "pkg:npm/left-pad@1.3.0",
            &fx.installed(),
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-06-09T00:00:00Z",
            false,
            false,
            cfg,
        )
        .await
    }

    async fn flip_fixture() -> Fixture {
        fixture().await
    }

    crate::vendor::test_support::npm_flip_suite!(flip_suite, Fixture, flip_fixture, flip_run);

    async fn fixture_with(pkg: &str, lock: &str) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let installed = root.join("node_modules/left-pad");
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(
            installed.join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(installed.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();

        let blobs = root.join(".socket/blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
        tokio::fs::write(blobs.join(&after_hash), PATCHED_INDEX)
            .await
            .unwrap();

        tokio::fs::write(root.join(PACKAGE_JSON), pkg.as_bytes())
            .await
            .unwrap();
        tokio::fs::write(root.join(YARN_LOCK), lock.as_bytes())
            .await
            .unwrap();
        tokio::fs::write(root.join(YARNRC), YARNRC_DEFAULT)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(ORIG_INDEX),
                after_hash,
                mode: None,
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-01T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: "test patch".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };

        Fixture {
            tmp,
            record,
            pkg_bytes: pkg.as_bytes().to_vec(),
            lock_bytes: lock.as_bytes().to_vec(),
        }
    }

    async fn fixture() -> Fixture {
        fixture_with(B3_BEFORE_PKG, B3_BEFORE_LOCK).await
    }

    fn expect_done(
        outcome: VendorOutcome,
    ) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        match outcome {
            VendorOutcome::Done {
                result,
                entry,
                warnings,
            } => (result, entry, warnings),
            VendorOutcome::Refused { code, detail } => {
                panic!("expected Done, got Refused {code}: {detail}")
            }
        }
    }

    fn expect_refused(outcome: VendorOutcome, want_code: &str) -> String {
        match outcome {
            VendorOutcome::Refused { code, detail } => {
                assert_eq!(code, want_code, "wrong refusal code ({detail})");
                detail
            }
            VendorOutcome::Done { result, .. } => {
                panic!(
                    "expected Refused {want_code}, got Done (success={})",
                    result.success
                )
            }
        }
    }

    #[tokio::test]
    async fn b3_fixture_oracle_pair_edit_is_byte_exact() {
        let fx = fixture().await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        let entry = entry.expect("success carries a ledger entry");

        // package.json: byte-for-byte the B3 after fixture.
        assert_eq!(
            tokio::fs::read_to_string(fx.pkg_path()).await.unwrap(),
            B3_AFTER_PKG
        );
        // yarn.lock: byte-for-byte modulo the recomputed hash= + checksum of
        // the tarball THIS build packed (checksum equality with the
        // captured value is berry_zip's own oracle test).
        let (hash6, checksum) = fx.packed_berry_facts().await;
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            spike_after_lock(&hash6, &checksum)
        );

        // Ledger shape: pkg record first (application order), lock second.
        assert_eq!(entry.flavor.as_deref(), Some("yarn-berry"));
        assert_eq!(entry.wiring.len(), 2);
        let pkg_rec = &entry.wiring[0];
        assert_eq!(
            (pkg_rec.file.as_str(), pkg_rec.kind.as_str()),
            (PACKAGE_JSON, KIND_RESOLUTION)
        );
        assert_eq!(pkg_rec.action, WiringAction::Added);
        assert_eq!(pkg_rec.key.as_deref(), Some("left-pad"));
        assert_eq!(
            pkg_rec.new,
            Some(json!(format!(
                "file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
            )))
        );
        let lock_rec = &entry.wiring[1];
        assert_eq!(
            (lock_rec.file.as_str(), lock_rec.kind.as_str()),
            (YARN_LOCK, KIND_LOCK_ENTRY)
        );
        assert_eq!(lock_rec.action, WiringAction::Rewritten);
        assert_eq!(
            lock_rec.key.as_deref(),
            Some(format!(
                "\"left-pad@file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz::locator=vendor-spike%40workspace%3A.\""
            ).as_str())
        );
        assert_eq!(
            lock_rec.original.as_ref().unwrap(),
            &json!([
                "\"left-pad@npm:1.3.0\":",
                "  version: 1.3.0",
                "  resolution: \"left-pad@npm:1.3.0\"",
                "  checksum: 10c0/3fb59c76e281a2f5c810ad71dbbb8eba8b10c6cf94733dc7f27b8c516a5376cacea53543e76f6ae477d866c8954b27f1e15ca349424c2542474eb5bb1d2b6955",
                "  languageName: node",
                "  linkType: hard"
            ]),
            "original must be the verbatim pre-vendor entry"
        );

        // Artifact facts + marker.
        let tgz = tokio::fs::read(fx.tgz_path()).await.unwrap();
        assert_eq!(
            entry.artifact.sha256,
            hex::encode(sha2::Sha256::digest(&tgz))
        );
        assert_eq!(entry.artifact.size, Some(tgz.len() as u64));
        assert!(fx
            .root()
            .join(format!(
                ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
            ))
            .exists());
    }

    #[tokio::test]
    async fn non_10c0_cache_key_is_refused_before_any_write() {
        let lock = B3_BEFORE_LOCK.replace("cacheKey: 10c0", "cacheKey: 10");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_yarn_berry_cache_unsupported",
        );
        assert!(
            detail.contains("`10`"),
            "names the found cacheKey: {detail}"
        );
        fx.assert_untouched().await;
    }

    #[tokio::test]
    async fn checksum_changing_yarnrc_knob_is_refused_by_name() {
        let fx = fixture().await;
        tokio::fs::write(
            fx.root().join(YARNRC),
            "nodeLinker: node-modules\ncompressionLevel: mixed\n",
        )
        .await
        .unwrap();
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_yarn_berry_cache_unsupported",
        );
        assert!(
            detail.contains("compressionLevel"),
            "names the knob: {detail}"
        );
        fx.assert_untouched().await;

        // An explicit `compressionLevel: 0` (the default) is fine.
        tokio::fs::write(
            fx.root().join(YARNRC),
            "nodeLinker: node-modules\ncompressionLevel: 0\n",
        )
        .await
        .unwrap();
        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
    }

    /// #370: `compressionLevel: 0` with a trailing YAML comment is the
    /// default yarn reads as `0`, so vendoring proceeds rather than refusing.
    #[tokio::test]
    async fn commented_default_compression_level_vendors() {
        let fx = fixture().await;
        tokio::fs::write(
            fx.root().join(YARNRC),
            "nodeLinker: node-modules\ncompressionLevel: 0 # keep yarn default\n",
        )
        .await
        .unwrap();
        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
    }

    #[tokio::test]
    async fn user_resolutions_entry_is_refused_never_overwritten() {
        let pkg = B3_BEFORE_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"left-pad\": \"1.2.0\"\n  }\n}",
        );
        let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("left-pad"), "{detail}");
        assert!(!fx.root().join(".socket/vendor").exists());
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
    }

    /// #783: a parent-scoped or glob selector that overrides the target
    /// (`pkg-a/left-pad`, `pkg-a/left-pad@^1.3.0`, `<root>/left-pad`,
    /// `@scope/parent/left-pad`, `**/left-pad`) is a user-authored override
    /// too. Yarn applies it before our bare pin, so vendoring beside it
    /// leaves a lock `--immutable` rejects: refuse and write nothing. A
    /// selector naming the target only as a PARENT overrides another
    /// package and still vendors.
    #[tokio::test]
    async fn parent_scoped_resolutions_selector_is_refused() {
        for selector in [
            "pkg-a/left-pad",
            "pkg-a/left-pad@^1.3.0",
            "vendor-spike/left-pad",
            "@scope/parent/left-pad",
            "**/left-pad",
        ] {
            let pkg = B3_BEFORE_PKG.replace(
                "  }\n}",
                &format!("  }},\n  \"resolutions\": {{\n    \"{selector}\": \"1.3.0\"\n  }}\n}}"),
            );
            assert_ne!(pkg, B3_BEFORE_PKG, "the fixture edit must hit");
            let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
            assert!(detail.contains(selector), "{selector}: {detail}");
            fx.assert_untouched().await;
        }

        // Vendoring only writes the bare key, so a parent-scoped selector
        // pointing into .socket/vendor (hand-copied, or another uuid) is
        // not ours to overwrite: it still refuses.
        let pkg = B3_BEFORE_PKG.replace(
            "  }\n}",
            &format!(
                "  }},\n  \"resolutions\": {{\n    \"pkg-a/left-pad\": \"file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz\"\n  }}\n}}"
            ),
        );
        let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;
        expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        fx.assert_untouched().await;

        let pkg = B3_BEFORE_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"left-pad/is-odd\": \"1.0.0\"\n  }\n}",
        );
        let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
    }

    /// A user-authored BARE-name pin to the exact version being vendored is
    /// taken over: the value moves to our spec, the wiring records the pin
    /// as `original`, and revert restores it (table kept). Range-keyed
    /// selectors keep refusing.
    #[tokio::test]
    async fn user_exact_pin_resolution_is_taken_over_and_revert_restores_it() {
        let pkg_before = B3_BEFORE_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"left-pad\": \"1.3.0\"\n  }\n}",
        );
        let fx = fixture_with(&pkg_before, B3_BEFORE_LOCK).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        let val = pkg["resolutions"]["left-pad"].as_str().unwrap();
        assert!(
            parse_vendor_path(val).is_some_and(|p| p.eco == "npm"),
            "pin value rewritten to our spec: {val}"
        );

        let rec = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_RESOLUTION)
            .unwrap();
        assert_eq!(rec.action, WiringAction::Rewritten);
        assert_eq!(
            rec.original,
            Some(Value::String("1.3.0".to_string())),
            "the user's pin is the original"
        );

        // Revert restores the pin in place (the resolutions table stays).
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert_eq!(
            pkg["resolutions"]["left-pad"],
            Value::String("1.3.0".to_string()),
            "pin restored"
        );

        // A range-keyed selector with the same value still refuses.
        let pkg = B3_BEFORE_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"left-pad@npm:1.x\": \"1.3.0\"\n  }\n}",
        );
        let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;
        expect_refused(fx.vendor(false).await, "vendor_override_conflict");
    }

    #[tokio::test]
    async fn missing_entry_and_other_version_guards() {
        // No left-pad entry at all.
        let lock = B3_BEFORE_LOCK.replace("left-pad@npm:1.3.0", "is-odd@npm:1.3.0");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("yarn install"), "{detail}");

        // A SECOND version of the name in the lock: the name-keyed
        // resolutions entry would move it too — refuse.
        let lock = format!(
            "{B3_BEFORE_LOCK}\n\"left-pad@npm:^1.2.0\":\n  version: 1.2.0\n  resolution: \"left-pad@npm:1.2.0\"\n  checksum: 10c0/aa\n  languageName: node\n  linkType: hard\n"
        );
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(
            detail.contains("1.2.0"),
            "names the other version: {detail}"
        );
        fx.assert_untouched().await;
    }

    /// An `alias@npm:left-pad@…` descriptor consumes the patched package
    /// under a different ident; the name-keyed resolutions entry can never
    /// move it, so vendoring must warn loudly about the unpatched copy
    /// instead of silently part-patching.
    #[tokio::test]
    async fn alias_descriptor_entry_warns_and_stays_untouched() {
        const ALIAS_BLOCK: &str = "\"safe-pad@npm:left-pad@1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n  checksum: 10c0/aa\n  languageName: node\n  linkType: hard\n";
        let lock = format!("{B3_BEFORE_LOCK}\n{ALIAS_BLOCK}");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "the plain entry still vendors");
        let warning = warnings
            .iter()
            .find(|w| w.code == "vendor_alias_entry_skipped")
            .unwrap_or_else(|| panic!("expected the alias skip warning: {warnings:?}"));
        assert!(
            warning.detail.contains("safe-pad@npm:left-pad@1.3.0"),
            "names the alias entry: {}",
            warning.detail
        );

        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        assert!(
            text.contains("left-pad@file:./"),
            "plain entry rewired: {text}"
        );
        assert!(
            text.contains(ALIAS_BLOCK),
            "alias entry byte-untouched: {text}"
        );

        // An alias of ANOTHER version is out of the patch's scope: no noise.
        let other = ALIAS_BLOCK.replace("1.3.0", "1.2.0");
        let lock = format!("{B3_BEFORE_LOCK}\n{other}");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let (result, _, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == "vendor_alias_entry_skipped"),
            "{warnings:?}"
        );
    }

    /// #939: yarn berry keys a `file:` tarball / directory, a url tarball
    /// and a `portal:` / `link:` dependency by the DEPENDENCY name
    /// (`lp2@…`), so a copy of left-pad@1.3.0 under another name escapes the
    /// name-keyed resolutions entry and installs unpatched. Vendoring still
    /// wires the registry entry, names that copy (`vendor_copy_unpatched`),
    /// and leaves it byte-untouched. So does an `exec:` script or a
    /// non-http git remote (#1630). Control: a `file:` / `portal:` copy
    /// holding another package is not named.
    #[tokio::test]
    async fn issue_939_other_name_copies_are_named() {
        let ws = "vendor-spike%40workspace%3A.";
        let url = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let cases = [
            (
                "file: tarball",
                format!("lp2@file:./forks/left-pad-1.3.0.tgz::locator={ws}"),
                "1.3.0",
                format!(
                    "lp2@file:./forks/left-pad-1.3.0.tgz#./forks/left-pad-1.3.0.tgz::hash=5c8e4c&locator={ws}"
                ),
            ),
            (
                "file: directory",
                format!("lp2@file:./forks/left-pad::locator={ws}"),
                "1.3.0",
                format!("lp2@file:./forks/left-pad#./forks/left-pad::hash=1a2b3c&locator={ws}"),
            ),
            (
                "registry tarball url",
                format!("lp2@{url}"),
                "1.3.0",
                format!("lp2@{url}"),
            ),
            (
                "portal:",
                format!("lp2@portal:./forks/left-pad::locator={ws}"),
                "0.0.0-use.local",
                format!("lp2@portal:./forks/left-pad::locator={ws}"),
            ),
            (
                "link:",
                format!("lp2@link:./forks/left-pad::locator={ws}"),
                "0.0.0-use.local",
                format!("lp2@link:./forks/left-pad::locator={ws}"),
            ),
            // #1630: the lock doesn't say which package these build or
            // clone, so they are named whatever is on disk.
            (
                "exec: script",
                format!("lp2@exec:./gen.js::locator={ws}"),
                "1.3.0",
                format!("lp2@exec:./gen.js#./gen.js::hash=db115a&locator={ws}"),
            ),
            (
                "git+ssh: remote",
                "lp2@git+ssh://git@github.com/stevemao/left-pad.git#v1.3.0".to_string(),
                "1.3.0",
                "lp2@git+ssh://git@github.com/stevemao/left-pad.git#commit=5d3c4f2".to_string(),
            ),
        ];
        for (case, key, version, resolution) in &cases {
            for fork in ["left-pad", "other-pkg"] {
                let named = fork == "left-pad"
                    || case.contains("url")
                    || case.contains("exec")
                    || case.contains("git");
                let block = format!(
                    "\n\"{key}\":\n  version: {version}\n  resolution: \"{resolution}\"\n  \
                     languageName: node\n  linkType: hard\n"
                );
                let lock = format!("{B3_BEFORE_LOCK}{block}");
                let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
                let forks = fx.tmp.path().join("forks");
                tokio::fs::create_dir_all(forks.join("left-pad"))
                    .await
                    .unwrap();
                tokio::fs::write(
                    forks.join("left-pad-1.3.0.tgz"),
                    crate::vex::discover::testing::npm_tgz(fork, "1.3.0"),
                )
                .await
                .unwrap();
                tokio::fs::write(
                    forks.join("left-pad/package.json"),
                    format!(r#"{{"name":"{fork}","version":"1.3.0"}}"#),
                )
                .await
                .unwrap();

                let (result, entry, warnings) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{case}: {:?}", result.error);
                assert!(entry.is_some(), "{case}: the registry entry still vendors");
                let copies: Vec<&VendorWarning> = warnings
                    .iter()
                    .filter(|w| w.code == "vendor_copy_unpatched")
                    .collect();
                assert_eq!(
                    copies.len(),
                    usize::from(named),
                    "{case}/{fork}: {warnings:?}"
                );
                if named {
                    assert!(
                        copies[0].detail.contains(&format!("`\"{key}\"`"))
                            && copies[0].detail.contains("UNPATCHED"),
                        "{case}: {}",
                        copies[0].detail
                    );
                }
                let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
                assert!(text.contains("left-pad@file:./"), "{case}: rewired: {text}");
                assert!(text.contains(&block), "{case}: copy byte-untouched: {text}");
            }
        }
    }

    /// #1540: a `portal:` / `link:` copy with an ABSOLUTE path is never read
    /// (#1516), so its package and version are unknown. It is named as a
    /// possible unpatched copy (`vendor_copy_unpatched`, unidentified
    /// wording) whatever its target holds, never taken as proof the package
    /// is installed, and the registry entry still vendors. It was dropped
    /// silently.
    #[tokio::test]
    async fn issue_1540_absolute_portal_and_link_copies_are_named() {
        for protocol in ["portal", "link"] {
            for fork in ["left-pad", "other-pkg"] {
                let ext = tempfile::tempdir().unwrap();
                tokio::fs::write(
                    ext.path().join("package.json"),
                    format!(r#"{{"name":"{fork}","version":"1.3.0"}}"#),
                )
                .await
                .unwrap();
                let abs = ext.path().to_string_lossy().replace('\\', "/");
                let key = format!("lp2@{protocol}:{abs}::locator=vendor-spike%40workspace%3A.");
                let block = format!(
                    "\n\"{key}\":\n  version: 0.0.0-use.local\n  resolution: \"{key}\"\n  \
                     languageName: node\n  linkType: soft\n"
                );
                let lock = format!("{B3_BEFORE_LOCK}{block}");
                let fx = fixture_with(B3_BEFORE_PKG, &lock).await;

                let (result, entry, warnings) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{protocol}/{fork}: {:?}", result.error);
                assert!(entry.is_some(), "{protocol}/{fork}: registry entry vendors");
                let copies: Vec<&VendorWarning> = warnings
                    .iter()
                    .filter(|w| w.code == "vendor_copy_unpatched")
                    .collect();
                assert_eq!(copies.len(), 1, "{protocol}/{fork}: {warnings:?}");
                assert!(
                    copies[0].detail.contains(&format!("`\"{key}\"`"))
                        && copies[0].detail.contains("installs a package under")
                        && copies[0].detail.contains("can't be read"),
                    "{protocol}/{fork}: {}",
                    copies[0].detail
                );
            }
        }
    }

    /// #1561: a RELATIVE `portal:` / `link:` copy whose target is missing,
    /// empty (the placeholder git leaves for a submodule CI never checked
    /// out) or holds a `package.json` that is no JSON (a Git LFS pointer) is
    /// as unknown as an
    /// absolute one (#1540): named as a possible unpatched copy, while the
    /// registry entry still vendors. It was dropped silently. Control: a
    /// `link:` to an existing plain directory with no `package.json` is no
    /// package copy and stays unnamed; a `portal:` to one is named, since
    /// yarn refuses a manifest-less portal (#1579).
    #[tokio::test]
    async fn issue_1561_missing_relative_portal_and_link_targets_are_named() {
        for protocol in ["portal", "link"] {
            for target in ["missing", "empty", "lfs-pointer", "plain-dir"] {
                let plain_dir = target == "plain-dir" && protocol == "link";
                let key = format!("lp2@{protocol}:./vend/lp::locator=vendor-spike%40workspace%3A.");
                let block = format!(
                    "\n\"{key}\":\n  version: 0.0.0-use.local\n  resolution: \"{key}\"\n  \
                     languageName: node\n  linkType: soft\n"
                );
                let lock = format!("{B3_BEFORE_LOCK}{block}");
                let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
                let dir = fx.tmp.path().join("vend/lp");
                match target {
                    "empty" => tokio::fs::create_dir_all(&dir).await.unwrap(),
                    "lfs-pointer" => {
                        tokio::fs::create_dir_all(&dir).await.unwrap();
                        tokio::fs::write(
                            dir.join("package.json"),
                            "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n",
                        )
                        .await
                        .unwrap();
                    }
                    "plain-dir" => {
                        tokio::fs::create_dir_all(&dir).await.unwrap();
                        tokio::fs::write(dir.join("logo.svg"), "<svg/>")
                            .await
                            .unwrap();
                    }
                    _ => {}
                }

                let (result, entry, warnings) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{protocol}/{target}: {:?}", result.error);
                assert!(entry.is_some(), "{protocol}/{target}: registry vendors");
                let copies: Vec<&VendorWarning> = warnings
                    .iter()
                    .filter(|w| w.code == "vendor_copy_unpatched")
                    .collect();
                if plain_dir {
                    assert!(copies.is_empty(), "{protocol}: {warnings:?}");
                    continue;
                }
                assert_eq!(copies.len(), 1, "{protocol}/{target}: {warnings:?}");
                assert!(
                    copies[0].detail.contains(&format!("`\"{key}\"`"))
                        && copies[0].detail.contains("installs a package under")
                        && copies[0].detail.contains("can't be read"),
                    "{protocol}/{target}: {}",
                    copies[0].detail
                );
            }
        }
    }

    /// #1579: a `portal:` target with no `package.json` (a `.gitkeep`
    /// placeholder; yarn refuses a manifest-less portal, so it is not what
    /// gets installed) and a linked manifest with no `name` are unknown, and
    /// one naming left-pad with no version may be left-pad: each is named as
    /// a possible unpatched copy while the registry entry still vendors.
    /// Controls: a `link:` to a placeholder directory (plain assets) and a
    /// versionless manifest naming another package stay unnamed.
    #[tokio::test]
    async fn issue_1579_portal_placeholder_and_versionless_linked_manifests_are_named() {
        for protocol in ["portal", "link"] {
            for (target, named) in [
                ("gitkeep", protocol == "portal"),
                ("no-name", true),
                ("no-version-left-pad", true),
                ("no-version-other", false),
            ] {
                let key = format!("lp2@{protocol}:./vend/lp::locator=vendor-spike%40workspace%3A.");
                let block = format!(
                    "\n\"{key}\":\n  version: 0.0.0-use.local\n  resolution: \"{key}\"\n  \
                     languageName: node\n  linkType: soft\n"
                );
                let lock = format!("{B3_BEFORE_LOCK}{block}");
                let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
                let dir = fx.tmp.path().join("vend/lp");
                tokio::fs::create_dir_all(&dir).await.unwrap();
                let (file, text) = match target {
                    "gitkeep" => (".gitkeep", ""),
                    "no-name" => ("package.json", r#"{"version":"1.3.0"}"#),
                    "no-version-left-pad" => ("package.json", r#"{"name":"left-pad"}"#),
                    _ => ("package.json", r#"{"name":"other-pkg"}"#),
                };
                tokio::fs::write(dir.join(file), text).await.unwrap();

                let (result, entry, warnings) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{protocol}/{target}: {:?}", result.error);
                assert!(entry.is_some(), "{protocol}/{target}: registry vendors");
                let copies: Vec<&VendorWarning> = warnings
                    .iter()
                    .filter(|w| w.code == "vendor_copy_unpatched")
                    .collect();
                if !named {
                    assert!(copies.is_empty(), "{protocol}/{target}: {warnings:?}");
                    continue;
                }
                assert_eq!(copies.len(), 1, "{protocol}/{target}: {warnings:?}");
                let (what, why) = if target == "no-version-left-pad" {
                    ("installs left-pad under", "names no version")
                } else {
                    ("installs a package under", "can't be read")
                };
                assert!(
                    copies[0].detail.contains(&format!("`\"{key}\"`"))
                        && copies[0].detail.contains(what)
                        && copies[0].detail.contains(why),
                    "{protocol}/{target}: {}",
                    copies[0].detail
                );
            }
        }
    }

    /// #939 (review): when left-pad@1.3.0 is locked ONLY under another
    /// dependency name, vendoring refuses `vendor_lock_entry_not_rewritable`
    /// naming that copy, in the loop and in the download plan alike, not
    /// `vendor_lock_entry_not_found` with a `yarn install` remedy that can't
    /// help. Control: a copy holding another package is still "not found".
    #[tokio::test]
    async fn issue_939_only_other_name_copies_are_refused_as_not_rewritable() {
        let ws = "vendor-spike%40workspace%3A.";
        let key = format!("lp2@file:./forks/left-pad::locator={ws}");
        let lock = B3_BEFORE_LOCK.replace(
            "\"left-pad@npm:1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n",
            &format!(
                "\"{key}\":\n  version: 1.3.0\n  \
                 resolution: \"lp2@file:./forks/left-pad#./forks/left-pad::hash=1a2b3c&locator={ws}\"\n"
            ),
        );
        assert!(
            lock.contains(&key) && !lock.contains("left-pad@npm:"),
            "{lock}"
        );
        for (fork, code) in [
            ("left-pad", "vendor_lock_entry_not_rewritable"),
            ("other-pkg", "vendor_lock_entry_not_found"),
        ] {
            let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
            let dir = fx.tmp.path().join("forks/left-pad");
            tokio::fs::create_dir_all(&dir).await.unwrap();
            tokio::fs::write(
                dir.join("package.json"),
                format!(r#"{{"name":"{fork}","version":"1.3.0"}}"#),
            )
            .await
            .unwrap();
            let detail = expect_refused(fx.vendor(false).await, code);
            if code == "vendor_lock_entry_not_rewritable" {
                assert!(detail.contains(&key), "{detail}");
                assert!(detail.contains("yarn install` will not help"), "{detail}");
            }
            fx.assert_untouched().await;
            let pre =
                preflight_packages(fx.tmp.path(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await;
            assert_eq!(pre, vec![Err(code)], "{fork}");
        }
    }

    /// When the ONLY entry for the patched version is an alias descriptor,
    /// the refusal must say so — the generic "make sure the package is
    /// installed" detail would send the user to a `yarn install` that
    /// changes nothing.
    #[tokio::test]
    async fn alias_only_lock_refuses_with_alias_detail() {
        let lock = B3_BEFORE_LOCK.replace(
            "\"left-pad@npm:1.3.0\":",
            "\"safe-pad@npm:left-pad@1.3.0\":",
        );
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("alias"), "{detail}");
        assert!(detail.contains("safe-pad@npm:left-pad@1.3.0"), "{detail}");
        fx.assert_untouched().await;
    }

    /// A wiring failure AFTER the tarball is packed (here: the fail-closed
    /// berry cache checksum refusing a non-ASCII filename) must unwind the
    /// freshly created uuid dir — no ledger entry exists for it, so
    /// `--revert` could never clean it up and the user would commit an
    /// unwired artifact.
    #[tokio::test]
    async fn post_pack_wiring_failure_unwinds_the_staged_artifact() {
        let fx = fixture().await;
        tokio::fs::write(fx.installed().join("café.js"), b"x")
            .await
            .unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(!result.success, "non-ASCII filename must fail the wiring");
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("no Yarn Berry checksum"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        fx.assert_untouched().await;
    }

    #[tokio::test]
    async fn rerun_is_in_sync_and_byte_stable() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());
        let pkg_first = tokio::fs::read(fx.pkg_path()).await.unwrap();
        let lock_first = tokio::fs::read(fx.lock_path()).await.unwrap();
        let tgz_first = tokio::fs::read(fx.tgz_path()).await.unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            entry.is_none(),
            "in-sync re-run must not produce a new ledger entry"
        );
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        assert!(
            result
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "{:?}",
            result.files_verified
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), pkg_first);
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), lock_first);
        assert_eq!(tokio::fs::read(fx.tgz_path()).await.unwrap(), tgz_first);
    }

    /// A reused ledger entry with no `yarnBerry10c0` (written before it was
    /// recorded, or by another npm flavor): the in-sync re-run takes the
    /// checksum from our own lock entry pinning `hash=` of the same verified
    /// bytes — with no service, offline, or against a service serving a
    /// re-encoded tarball, and without a request — but never from an entry
    /// pinning other bytes.
    #[tokio::test]
    async fn in_sync_rerun_recovers_a_missing_ledger_checksum_from_our_lock_entry() {
        use crate::vendor::test_support as ts;
        use crate::vendor::VendorSource;

        async fn rerun(
            fx: &Fixture,
            service: Option<&crate::vendor::VendorServiceConfig>,
        ) -> VendorOutcome {
            let blobs = fx.root().join(".socket/blobs");
            vendor_yarn_berry(
                "pkg:npm/left-pad@1.3.0",
                &fx.installed(),
                fx.root(),
                &fx.record,
                &PatchSources::blobs_only(&blobs),
                "2026-06-09T00:00:00Z",
                false,
                false,
                service,
            )
            .await
        }

        let bare_lock = B3_BEFORE_LOCK.replace("checksum: 10c0/", "checksum: ");
        for lock in [B3_BEFORE_LOCK, bare_lock.as_str()] {
            let fx = fixture_with(B3_BEFORE_PKG, lock).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let mut entry = entry.expect("run 1 wires");
            assert!(entry.artifact.yarn_berry10c0.is_some());
            entry.artifact.yarn_berry10c0 = None;
            ts::persist(fx.root(), "pkg:npm/left-pad@1.3.0", entry).await;
            let pkg_first = tokio::fs::read(fx.pkg_path()).await.unwrap();
            let lock_first = tokio::fs::read(fx.lock_path()).await.unwrap();
            let tgz_first = tokio::fs::read(fx.tgz_path()).await.unwrap();

            let server = wiremock::MockServer::start().await;
            ts::mount_granted(&server, UUID, "left-pad-1.3.0.tgz", &ts::regzip(&tgz_first)).await;
            let offline = ts::service_cfg(&server.uri(), VendorSource::Service, true);
            let reencoded = ts::service_cfg(&server.uri(), VendorSource::Service, false);
            for (service, asks_service) in [
                (None, false),
                (Some(&offline), false),
                (Some(&reencoded), true),
            ] {
                let requests_before = ts::request_count(&server).await;
                let (result, entry, _) = expect_done(rerun(&fx, service).await);
                assert!(result.success, "{:?}", result.error);
                assert!(entry.is_none(), "in-sync re-run writes no ledger entry");
                assert!(
                    result
                        .files_verified
                        .iter()
                        .all(|v| v.status == VerifyStatus::AlreadyPatched),
                    "{:?}",
                    result.files_verified
                );
                assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), pkg_first);
                assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), lock_first);
                assert_eq!(tokio::fs::read(fx.tgz_path()).await.unwrap(), tgz_first);
                // Online, the service is asked first; offline or without one,
                // nothing goes out.
                assert_eq!(
                    ts::request_count(&server).await > requests_before,
                    asks_service
                );
            }

            // Our entry pinning other bytes vouches for nothing.
            let tampered = String::from_utf8(lock_first)
                .unwrap()
                .replace("::hash=", "::hash=0");
            tokio::fs::write(fx.lock_path(), &tampered).await.unwrap();
            // Without the service, a retry online is the remedy.
            let (result, entry, _) = expect_done(rerun(&fx, None).await);
            assert!(!result.success);
            let error = result.error.unwrap_or_default();
            assert!(
                error.contains("no Yarn Berry checksum")
                    && error.contains("re-run online")
                    && !error.contains("--revert"),
                "{error}"
            );
            assert!(entry.is_none());
            // A service serving other bytes can never vouch: only a revert
            // and a fresh vendor can wire it.
            let (result, entry, _) = expect_done(rerun(&fx, Some(&reencoded)).await);
            assert!(!result.success);
            let error = result.error.unwrap_or_default();
            assert!(
                error.contains("serves other bytes") && error.contains("vendor --revert"),
                "{error}"
            );
            assert!(entry.is_none());
            assert_eq!(
                tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
                tampered
            );
            assert_eq!(tokio::fs::read(fx.tgz_path()).await.unwrap(), tgz_first);
        }
    }

    #[tokio::test]
    async fn dry_run_writes_nothing() {
        let fx = fixture().await;
        let (result, entry, _) = expect_done(fx.vendor(true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none());
        assert!(result.files_patched.is_empty());
        fx.assert_untouched().await;
        assert_eq!(
            tokio::fs::read(fx.installed().join("index.js"))
                .await
                .unwrap(),
            ORIG_INDEX,
            "vendor never patches the installed copy in place"
        );
    }

    #[tokio::test]
    async fn dependency_submaps_are_carried_into_the_new_entry() {
        // A target entry WITH a dependencies sub-map; the patch also rewrites
        // package.json, which must surface the loud staleness advisory.
        let lock = B3_BEFORE_LOCK.replace(
            "  resolution: \"left-pad@npm:1.3.0\"\n  checksum:",
            "  resolution: \"left-pad@npm:1.3.0\"\n  dependencies:\n    wow: \"npm:^1.0.0\"\n  checksum:",
        );
        let mut fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let before: &[u8] = br#"{"name":"left-pad","version":"1.3.0"}"#;
        let after: &[u8] = br#"{"name":"left-pad","version":"1.3.0","description":"patched"}"#;
        let after_hash = compute_git_sha256_from_bytes(after);
        tokio::fs::write(fx.root().join(".socket/blobs").join(&after_hash), after)
            .await
            .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(before),
                after_hash,
                mode: None,
            },
        );

        let (result, _, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_dep_manifest_stale"),
            "{warnings:?}"
        );

        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let (_, checksum) = fx.packed_berry_facts().await;
        assert!(
            text.contains(&format!(
                "&locator=vendor-spike%40workspace%3A.\"\n  dependencies:\n    wow: \"npm:^1.0.0\"\n  checksum: {checksum}"
            )),
            "sub-map carried between resolution and checksum: {text}"
        );
    }

    /// #920: the `package.json` advisory is emitted once, by the run that
    /// wires — an in-sync re-run of a manifest-rewriting patch is a quiet
    /// AlreadyPatched.
    #[tokio::test]
    async fn manifest_rewriting_rerun_is_in_sync_without_the_manifest_warning() {
        let mut fx = fixture().await;
        let before: &[u8] = br#"{"name":"left-pad","version":"1.3.0"}"#;
        let after: &[u8] = br#"{"name":"left-pad","version":"1.3.0","sideEffects":false}"#;
        let after_hash = compute_git_sha256_from_bytes(after);
        tokio::fs::write(fx.root().join(".socket/blobs").join(&after_hash), after)
            .await
            .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(before),
                after_hash,
                mode: None,
            },
        );
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_some(), "{:?}", result.error);
        let manifest_warnings = |w: &[VendorWarning]| {
            w.iter()
                .filter(|w| w.code.starts_with("vendor_dep_manifest"))
                .count()
        };
        assert_eq!(manifest_warnings(&warnings), 1, "{warnings:?}");

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_none(), "{:?}", result.error);
        assert_eq!(manifest_warnings(&warnings), 0, "{warnings:?}");
    }

    /// #697: yarn writes `checksum:` after `bin:` and before `conditions:`
    /// (special keys first, the rest alphabetically). A platform-conditional
    /// entry's `conditions:` must stay after the checksum the vendored entry
    /// writes, or every `yarn install --immutable` fails YN0028.
    #[tokio::test]
    async fn issue_697_conditional_entry_keeps_yarn_field_order() {
        let lock = B3_BEFORE_LOCK.replace(
            "  resolution: \"left-pad@npm:1.3.0\"\n  checksum: 10c0/3fb59c76e281a2f5c810ad71dbbb8eba8b10c6cf94733dc7f27b8c516a5376cacea53543e76f6ae477d866c8954b27f1e15ca349424c2542474eb5bb1d2b6955\n",
            "  resolution: \"left-pad@npm:1.3.0\"\n  dependencies:\n    wow: \"npm:^1.0.0\"\n  dependenciesMeta:\n    wow:\n      optional: true\n  conditions: os=linux & cpu=x64\n",
        );
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);

        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let (_, checksum) = fx.packed_berry_facts().await;
        assert!(
            text.contains(&format!(
                "&locator=vendor-spike%40workspace%3A.\"\n  dependencies:\n    wow: \"npm:^1.0.0\"\n  \
                 dependenciesMeta:\n    wow:\n      optional: true\n  checksum: {checksum}\n  \
                 conditions: os=linux & cpu=x64\n  languageName: node\n  linkType: hard\n"
            )),
            "checksum between the dependency maps and conditions: {text}"
        );
    }

    /// #718: yarn builds a `file:` entry from the tarball's own package.json,
    /// not from the registry metadata the `npm:` entry came from. The
    /// registry normalizes `bin` paths (`bin/cli.js`) while the published
    /// manifest keeps its spelling (`./bin/cli.js`), so the vendored entry
    /// must carry the tarball's `bin:` or yarn rewrites it on every install.
    #[tokio::test]
    async fn issue_718_bin_map_comes_from_the_tarball_manifest() {
        let lock = B3_BEFORE_LOCK.replace(
            "  resolution: \"left-pad@npm:1.3.0\"\n  checksum:",
            "  resolution: \"left-pad@npm:1.3.0\"\n  bin:\n    left-pad: bin/cli.js\n  checksum:",
        );
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        tokio::fs::write(
            fx.installed().join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0","bin":{"left-pad":"./bin/cli.js","@scope/lp-extra":"bin\\extra.js"}}"#,
        )
        .await
        .unwrap();
        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);

        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let (_, checksum) = fx.packed_berry_facts().await;
        assert!(
            text.contains(&format!(
                "&locator=vendor-spike%40workspace%3A.\"\n  bin:\n    left-pad: ./bin/cli.js\n    \
                 lp-extra: bin/extra.js\n  checksum: {checksum}\n"
            )),
            "bin map read from the packed tarball's package.json: {text}"
        );
        assert!(!text.contains("left-pad: bin/cli.js"), "{text}");
    }

    /// #737: yarn's npm resolver gives a registry entry whose scripts run
    /// node-gyp an implicit `node-gyp: "npm:latest"` dependency; the `file:`
    /// entry yarn builds from the tarball has none, and the entries only
    /// node-gyp reached go with it (yarn drops them on the next install, so
    /// `--immutable` fails YN0028 while they stay). Revert puts all of it
    /// back byte for byte.
    #[tokio::test]
    async fn issue_737_implicit_node_gyp_and_its_subtree_are_dropped_and_reverted() {
        let lock = B3_BEFORE_LOCK
            .replace(
                "  resolution: \"left-pad@npm:1.3.0\"\n  checksum:",
                "  resolution: \"left-pad@npm:1.3.0\"\n  dependencies:\n    \
                 node-gyp: \"npm:latest\"\n  checksum:",
            )
            .replace(
                "\"vendor-spike@workspace:.\":",
                "\"node-gyp@npm:latest\":\n  version: 13.1.0\n  resolution: \
                 \"node-gyp@npm:13.1.0\"\n  dependencies:\n    nopt: \"npm:^10.0.0\"\n    \
                 shared: \"npm:^1.0.0\"\n  checksum: 10c0/aa\n  languageName: node\n  \
                 linkType: hard\n\n\"nopt@npm:^10.0.0\":\n  version: 10.0.1\n  resolution: \
                 \"nopt@npm:10.0.1\"\n  checksum: 10c0/bb\n  languageName: node\n  \
                 linkType: hard\n\n\"shared@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \
                 \"shared@npm:1.0.0\"\n  checksum: 10c0/cc\n  languageName: node\n  \
                 linkType: hard\n\n\"vendor-spike@workspace:.\":",
            )
            .replace(
                "    left-pad: \"npm:1.3.0\"\n",
                "    left-pad: \"npm:1.3.0\"\n    shared: \"npm:^1.0.0\"\n",
            );
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let (hash6, checksum) = fx.packed_berry_facts().await;
        let expected = spike_after_lock(&hash6, &checksum).replace(
            "\"vendor-spike@workspace:.\":",
            "\"shared@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"shared@npm:1.0.0\"\n  \
             checksum: 10c0/cc\n  languageName: node\n  linkType: hard\n\n\
             \"vendor-spike@workspace:.\":",
        );
        let expected = expected.replace(
            "    left-pad: \"npm:1.3.0\"\n",
            "    left-pad: \"npm:1.3.0\"\n    shared: \"npm:^1.0.0\"\n",
        );
        assert_eq!(text, expected);
        let pruned: Vec<&WiringRecord> = entry
            .wiring
            .iter()
            .filter(|w| w.kind == KIND_LOCK_ENTRY_PRUNED)
            .collect();
        assert_eq!(pruned.len(), 2, "{pruned:#?}");

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            lock,
            "yarn.lock restored byte-for-byte, pruned entries included"
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
    }

    #[tokio::test]
    async fn commit_pair_unwinds_package_json_when_the_lock_write_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(root.join(PACKAGE_JSON), b"orig-pkg")
            .await
            .unwrap();
        // A directory at the lock path makes the atomic rename fail.
        tokio::fs::create_dir(root.join(YARN_LOCK)).await.unwrap();

        let err = commit_pair(root, b"new-pkg", b"orig-pkg", b"new-lock")
            .await
            .unwrap_err();
        assert!(err.contains("restored"), "{err}");
        assert_eq!(
            tokio::fs::read(root.join(PACKAGE_JSON)).await.unwrap(),
            b"orig-pkg",
            "package.json unwound to its original bytes"
        );
    }

    /// package.json and yarn.lock are user-owned files we merely edit: the
    /// vendor pair commit and the revert restore must keep their permission
    /// bits (a 0600 private file must not silently become umask-default 0644).
    #[cfg(unix)]
    #[tokio::test]
    async fn pair_writes_preserve_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture().await;
        tokio::fs::set_permissions(fx.pkg_path(), std::fs::Permissions::from_mode(0o600))
            .await
            .unwrap();
        tokio::fs::set_permissions(fx.lock_path(), std::fs::Permissions::from_mode(0o640))
            .await
            .unwrap();
        let mode = |path: PathBuf| async move {
            tokio::fs::metadata(path)
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(
            mode(fx.pkg_path()).await,
            0o600,
            "vendor must preserve package.json's mode"
        );
        assert_eq!(
            mode(fx.lock_path()).await,
            0o640,
            "vendor must preserve yarn.lock's mode"
        );

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            mode(fx.pkg_path()).await,
            0o600,
            "revert must preserve package.json's mode"
        );
        assert_eq!(
            mode(fx.lock_path()).await,
            0o640,
            "revert must preserve yarn.lock's mode"
        );
    }

    #[tokio::test]
    async fn revert_round_trips_both_files_and_removes_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // Dry-run revert: nothing restored or removed.
        let outcome = revert_yarn_berry(&entry, fx.root(), true).await;
        assert!(outcome.success);
        assert!(fx.tgz_path().exists());

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read(fx.pkg_path()).await.unwrap(),
            fx.pkg_bytes,
            "package.json restored byte-for-byte (empty resolutions table dropped)"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "yarn.lock restored byte-for-byte"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #1082: an `npm:` alias of the vendored package added after
    /// vendoring keeps its own registry entry. The revert puts the
    /// pre-vendor entry back, which resolves to the same locator, so it is
    /// merged into the alias entry the way yarn writes them; two entries
    /// with one `resolution:` fail every `yarn install --immutable`.
    #[tokio::test]
    async fn revert_merges_into_an_alias_entry_added_after_vendoring() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let checksum = "3fb59c76e281a2f5c810ad71dbbb8eba8b10c6cf94733dc7f27b8c516a5376cacea53543e76f6ae477d866c8954b27f1e15ca349424c2542474eb5bb1d2b6955";
        let alias = format!(
            "\"lp@npm:left-pad@1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n  \
             checksum: 10c0/{checksum}\n  languageName: node\n  linkType: hard\n\n"
        );
        let vendored = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let with_alias = vendored.replacen(
            "\"vendor-spike@workspace:.\":",
            &format!("{alias}\"vendor-spike@workspace:.\":"),
            1,
        );
        assert_ne!(with_alias, vendored);
        tokio::fs::write(fx.lock_path(), &with_alias).await.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            B3_BEFORE_LOCK.replace(
                "\"left-pad@npm:1.3.0\":",
                "\"left-pad@npm:1.3.0, lp@npm:left-pad@1.3.0\":"
            ),
            "the restored entry and the alias entry are one entry"
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
    }

    // ── #759: the restored entry follows the live lock ────────────────────

    const LP_CHECKSUM_HEX: &str = "3fb59c76e281a2f5c810ad71dbbb8eba8b10c6cf94733dc7f27b8c516a5376cacea53543e76f6ae477d866c8954b27f1e15ca349424c2542474eb5bb1d2b6955";

    const WS_PKG: &str = r#"{
  "name": "root",
  "private": true,
  "workspaces": [
    "packages/*"
  ],
  "dependencies": {
    "left-pad": "^1.3.0"
  }
}
"#;

    /// A two-workspace lock: the root declares `left-pad@^1.3.0`, member
    /// `b` declares `b_dep` (nothing, or its own left-pad range), and the
    /// left-pad entry is keyed by `key`.
    fn ws_lock(key: &str, b_dep: Option<&str>) -> String {
        let b_deps = b_dep
            .map(|r| format!("  dependencies:\n    left-pad: \"npm:{r}\"\n"))
            .unwrap_or_default();
        format!(
            "# This file is generated by running \"yarn install\" inside your project.\n\
             # Manual changes might be lost - proceed with caution!\n\n\
             __metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
             \"b@workspace:packages/b\":\n  version: 0.0.0-use.local\n  \
             resolution: \"b@workspace:packages/b\"\n{b_deps}  languageName: unknown\n  \
             linkType: soft\n\n\
             \"{key}\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n  \
             checksum: 10c0/{LP_CHECKSUM_HEX}\n  languageName: node\n  linkType: hard\n\n\
             \"root@workspace:.\":\n  version: 0.0.0-use.local\n  \
             resolution: \"root@workspace:.\"\n  dependencies:\n    \
             left-pad: \"npm:^1.3.0\"\n  languageName: unknown\n  linkType: soft\n"
        )
    }

    /// Member `b`'s dependency edit, made by `yarn install` while vendored:
    /// only the workspace stanza changes (the `resolutions` pin routes
    /// every left-pad descriptor to the vendored entry).
    async fn set_member_dep(fx: &Fixture, from: Option<&str>, to: Option<&str>) {
        let deps = |r: Option<&str>| {
            r.map(|r| format!("  dependencies:\n    left-pad: \"npm:{r}\"\n"))
                .unwrap_or_default()
        };
        let stanza = |r: Option<&str>| {
            format!(
                "\"b@workspace:packages/b\":\n  version: 0.0.0-use.local\n  \
                 resolution: \"b@workspace:packages/b\"\n{}  languageName: unknown\n",
                deps(r)
            )
        };
        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let edited = text.replacen(&stanza(from), &stanza(to), 1);
        assert_ne!(edited, text, "member stanza edited");
        tokio::fs::write(fx.lock_path(), edited).await.unwrap();
    }

    /// #759: vendored under yarn 4.0.x (bare checksums), then a yarn 4.1+
    /// install respells every checksum `10c0/<hex>`. The revert writes the
    /// restored entry in the lock's current spelling, not the recorded one;
    /// a bare line among prefixed ones fails every `--immutable` (YN0028).
    #[tokio::test]
    async fn issue_759_revert_follows_a_checksum_respelling_since_vendoring() {
        let bare_before = B3_BEFORE_LOCK.replace("checksum: 10c0/", "checksum: ");
        let fx = fixture_with(B3_BEFORE_PKG, &bare_before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        assert!(lock_spells_bare_checksums(&vendored));
        // `yarn set version 4.18` + `yarn install`.
        let upgraded: String = vendored
            .lines()
            .map(|l| match l.strip_prefix("  checksum: ") {
                Some(hex) => format!("  checksum: 10c0/{hex}"),
                None => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        tokio::fs::write(fx.lock_path(), &upgraded).await.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            B3_BEFORE_LOCK,
            "the restored checksum is prefixed like every other entry"
        );

        // The reverse (a lock respelled bare since) follows the lock too.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        tokio::fs::write(
            fx.lock_path(),
            vendored.replace("checksum: 10c0/", "checksum: "),
        )
        .await
        .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            bare_before
        );
    }

    /// #759: a workspace member adds a descriptor of the vendored package
    /// while it is vendored. The `resolutions` pin routes it to the
    /// vendored entry, so the lock gets no entry for it; the revert keys
    /// the restored entry by it too, the way yarn writes it.
    #[tokio::test]
    async fn issue_759_revert_keys_a_descriptor_added_since_vendoring() {
        let before = ws_lock("left-pad@npm:^1.3.0", None);
        let fx = fixture_with(WS_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        set_member_dep(&fx, None, Some("1.3.0")).await;

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            ws_lock("left-pad@npm:1.3.0, left-pad@npm:^1.3.0", Some("1.3.0")),
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
    }

    /// #759: a workspace member removes its descriptor of the vendored
    /// package while it is vendored (another keeps one). The revert drops
    /// the removed descriptor from the restored key, as yarn would; the
    /// vendored twin of the hosted #1435.
    #[tokio::test]
    async fn issue_759_revert_drops_a_descriptor_removed_since_vendoring() {
        let before = ws_lock("left-pad@npm:1.3.0, left-pad@npm:^1.3.0", Some("1.3.0"));
        let fx = fixture_with(WS_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        set_member_dep(&fx, Some("1.3.0"), None).await;

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            ws_lock("left-pad@npm:^1.3.0", None),
        );
    }

    /// #2935: a `catalog:` dependency is declared as `left-pad@catalog:`,
    /// and yarn keys the entry by the `npm:` descriptor the `.yarnrc.yml`
    /// catalog expands it to. Beside a plain range of the same package in
    /// another workspace, the revert must keep that descriptor in the
    /// restored key, or every `yarn install --immutable` fails YN0028. A
    /// `packageExtensions` dependency keys the entry the same way, and no
    /// dependency map of the lock lists it.
    #[tokio::test]
    async fn issue_2935_revert_keeps_the_descriptors_yarnrc_declares() {
        const KEY: &str = "left-pad@npm:1.3.0, left-pad@npm:^1.3.0";
        const EXTENSION: &str =
            "packageExtensions:\n  \"host@*\":\n    dependencies:\n      left-pad: ^1.3.0\n";
        let extended_catalog = format!("catalog:\n  left-pad: 1.3.0\n{EXTENSION}");
        for (label, root_dep, member_dep, rc) in [
            (
                "root on the default catalog",
                "catalog:",
                Some("npm:^1.3.0"),
                "catalog:\n  left-pad: 1.3.0\n",
            ),
            (
                "member on the default catalog",
                "npm:^1.3.0",
                Some("catalog:"),
                "catalog:\n  left-pad: 1.3.0\n",
            ),
            (
                "root on a named catalog",
                "catalog:legacy",
                Some("npm:^1.3.0"),
                "catalogs:\n  legacy:\n    left-pad: \"npm:1.3.0\"\n",
            ),
            (
                "a catalog beside a package extension",
                "catalog:",
                None,
                extended_catalog.as_str(),
            ),
            (
                "a plain version beside a package extension",
                "npm:1.3.0",
                None,
                EXTENSION,
            ),
        ] {
            let before = ws_lock(KEY, member_dep.map(|_| "^1.3.0"))
                .replacen(
                    "left-pad: \"npm:^1.3.0\"\n  languageName: unknown\n  linkType: soft\n\n",
                    &format!(
                        "left-pad: \"{}\"\n  languageName: unknown\n  linkType: soft\n\n",
                        member_dep.unwrap_or_default()
                    ),
                    1,
                )
                .replace(
                    "resolution: \"root@workspace:.\"\n  dependencies:\n    left-pad: \"npm:^1.3.0\"",
                    &format!(
                        "resolution: \"root@workspace:.\"\n  dependencies:\n    left-pad: \"{root_dep}\""
                    ),
                );
            assert!(
                before.contains(&format!("left-pad: \"{root_dep}\"")),
                "{label}: {before}"
            );
            // The package the extension extends; its entry lists no
            // dependency, as yarn writes it.
            let before = if rc.contains("packageExtensions") {
                before.replace(
                    &format!("\"{KEY}\":"),
                    &format!(
                        "\"host@npm:1.0.0\":\n  version: 1.0.0\n  \
                         resolution: \"host@npm:1.0.0\"\n  checksum: 10c0/{}\n  \
                         languageName: node\n  linkType: hard\n\n\"{KEY}\":",
                        "4".repeat(128)
                    ),
                )
            } else {
                before
            };
            let pkg = WS_PKG.replace(
                "\"left-pad\": \"^1.3.0\"",
                &format!(
                    "\"left-pad\": \"{}\"",
                    root_dep.strip_prefix("npm:").unwrap_or(root_dep)
                ),
            );
            let fx = fixture_with(&pkg, &before).await;
            tokio::fs::write(fx.root().join(YARNRC), format!("{YARNRC_DEFAULT}{rc}"))
                .await
                .unwrap();
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();

            let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
            assert!(outcome.success, "{label}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{label}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
                before,
                "{label}"
            );
        }
    }

    /// #2935: what `.yarnrc.yml` declares only keeps a descriptor the
    /// recorded key carries. An extension of a package the project does
    /// not hold, or a catalog range nothing references, adds none.
    #[tokio::test]
    async fn issue_2935_yarnrc_declarations_add_no_descriptor() {
        let rc = "catalog:\n  left-pad: 1.3.0\npackageExtensions:\n  \"absent@*\":\n    \
                  dependencies:\n      left-pad: ^1.0.0\n  \"b@*\":\n    dependencies:\n      \
                  left-pad: ^1.2.0\n";
        let before = ws_lock("left-pad@npm:^1.3.0", None);
        let fx = fixture_with(WS_PKG, &before).await;
        tokio::fs::write(fx.root().join(YARNRC), format!("{YARNRC_DEFAULT}{rc}"))
            .await
            .unwrap();
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            before
        );
    }

    /// #2935 review: a `.yarnrc.yml` that is there and cannot be read
    /// (not UTF-8) hides its catalogs, so it is not read as declaring
    /// none: the revert keeps every descriptor of the recorded key.
    #[tokio::test]
    async fn issue_2935_an_unreadable_yarnrc_drops_no_descriptor() {
        let before = ws_lock("left-pad@npm:1.3.0, left-pad@npm:^1.3.0", Some("^1.3.0")).replace(
            "resolution: \"root@workspace:.\"\n  dependencies:\n    left-pad: \"npm:^1.3.0\"",
            "resolution: \"root@workspace:.\"\n  dependencies:\n    left-pad: \"catalog:\"",
        );
        let pkg = WS_PKG.replace("\"left-pad\": \"^1.3.0\"", "\"left-pad\": \"catalog:\"");
        let fx = fixture_with(&pkg, &before).await;
        tokio::fs::write(
            fx.root().join(YARNRC),
            format!("{YARNRC_DEFAULT}catalog:\n  left-pad: 1.3.0\n"),
        )
        .await
        .unwrap();
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(fx.root().join(YARNRC), [0xff, 0xfe, b'\n'])
            .await
            .unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            before
        );
    }

    /// #759: a descriptor added since vendoring that the restored version
    /// does not satisfy needs its own entry, which only `yarn install` can
    /// resolve: the restored key stays as recorded, and the revert says so.
    #[tokio::test]
    async fn issue_759_revert_warns_about_a_descriptor_it_cannot_lock() {
        let before = ws_lock("left-pad@npm:^1.3.0", None);
        let fx = fixture_with(WS_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        set_member_dep(&fx, None, Some("^2.0.0")).await;

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let codes: Vec<&str> = outcome.warnings.iter().map(|w| w.code).collect();
        assert_eq!(
            codes,
            ["vendor_lock_descriptor_unlocked"],
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome.warnings[0].detail.contains("left-pad@npm:^2.0.0"),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            ws_lock("left-pad@npm:^1.3.0", Some("^2.0.0")),
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #759 review: a user `resolutions` pin vendoring took over keys the
    /// entry by its own range (`left-pad@npm:1.3.0`), which no dependency
    /// map declares (the root says `^1.3.0`). An unchanged lock reverts
    /// byte-exactly; the key is not rebuilt from the dependency maps.
    #[tokio::test]
    async fn issue_759_taken_over_user_pin_keeps_its_key() {
        let pkg = WS_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"left-pad\": \"1.3.0\"\n  }\n}",
        );
        let before = ws_lock("left-pad@npm:1.3.0", None);
        let fx = fixture_with(&pkg, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            before
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
    }

    /// #759 review: a `--preserve-state` revert restores (and respells) the
    /// entry but keeps the artifact; the next revert recognizes that
    /// restore and converges silently instead of reporting the entry
    /// removed.
    #[tokio::test]
    async fn issue_759_second_revert_pass_converges_on_a_rebased_entry() {
        let bare_before = B3_BEFORE_LOCK.replace("checksum: 10c0/", "checksum: ");
        let fx = fixture_with(B3_BEFORE_PKG, &bare_before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let upgraded = vendored.replace("checksum: ", "checksum: 10c0/");
        tokio::fs::write(fx.lock_path(), &upgraded).await.unwrap();

        let keep = RevertOpts {
            dry_run: false,
            keep_artifact: true,
        };
        let outcome = revert_yarn_berry_opts(&entry, fx.root(), keep).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            B3_BEFORE_LOCK
        );
        assert!(
            fx.tgz_path().exists(),
            "--preserve-state keeps the artifact"
        );

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            B3_BEFORE_LOCK
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #759 review: a lock whose line endings were mixed since vendoring is
    /// not rendered through the stanza view (which would flatten every
    /// CRLF): the byte splice restores the entry and every other line keeps
    /// its terminator.
    #[tokio::test]
    async fn issue_759_mixed_line_endings_are_not_flattened() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let mixed = vendored.replace("checksum: 10c0/", "checksum: ").replacen(
            "__metadata:\n",
            "__metadata:\r\n",
            1,
        );
        tokio::fs::write(fx.lock_path(), &mixed).await.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let reverted = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        assert!(reverted.contains("__metadata:\r\n"), "{reverted}");
        assert!(reverted.contains("\"left-pad@npm:1.3.0\":\n"), "{reverted}");
    }

    #[test]
    fn lock_checksum_spelling_tells_none_from_prefixed() {
        let entry = |c: &str| format!("\"a@npm:1\":\n  version: 1.0.0\n  checksum: {c}\n");
        assert_eq!(lock_checksum_spelling(&entry("abcd")), Some(true));
        assert_eq!(lock_checksum_spelling(&entry("10c0/abcd")), Some(false));
        assert_eq!(
            lock_checksum_spelling("\"a@npm:1\":\n  version: 1.0.0\n"),
            None
        );
        assert_eq!(spell_checksum("abcd", false), "10c0/abcd");
        assert_eq!(spell_checksum("10c0/abcd", true), "abcd");
        assert_eq!(spell_checksum("abcd", true), "abcd");
    }

    #[tokio::test]
    async fn revert_leaves_drifted_fragments_alone_with_warnings() {
        // Lock drift: the user re-resolved our entry back to the registry.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        // Replace the ENTIRE resolution line (any leftover vendor-path tail
        // would still parse as ours and defeat the drift simulation).
        let drifted: String = text
            .lines()
            .map(|l| {
                if l.starts_with("  resolution: \"left-pad@file:") {
                    "  resolution: \"left-pad@npm:1.3.0\"".to_string()
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        assert_ne!(drifted, text, "the drift edit must hit");
        tokio::fs::write(fx.lock_path(), &drifted).await.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        // The drifted lock entry stays; the (still-ours) resolutions entry
        // was removed; the artifact is KEPT (the drifted
        // entry's recorded original may still be needed later) and the keep
        // is surfaced.
        let after = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        assert!(
            after.contains("left-pad@file:")
                && after.contains("  resolution: \"left-pad@npm:1.3.0\""),
            "drifted entry left alone: {after}"
        );
        let pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert!(pkg.get("resolutions").is_none());
        assert!(fx.tgz_path().exists(), "drift-skip must keep the artifact");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_artifact_kept"),
            "the keep must be surfaced: {:?}",
            outcome.warnings
        );

        // KEEP-GATE LIVENESS: undo ONLY the lock drift (repoint the
        // resolution line back at the vendored locator). The resolutions
        // entry the first revert already removed must now read as CONVERGED
        // (Added record + key absent), not drifted — otherwise every later
        // revert would hit the "no longer exists; nothing to remove" branch
        // and keep the artifacts + ledger entry forever.
        let vendored_resolution = text
            .lines()
            .find(|l| l.starts_with("  resolution: \"left-pad@file:"))
            .expect("the vendored lock must carry our resolution line")
            .to_string();
        let healed = after.replace("  resolution: \"left-pad@npm:1.3.0\"", &vendored_resolution);
        assert_ne!(healed, after, "the undo edit must hit");
        tokio::fs::write(fx.lock_path(), &healed).await.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "the already-removed resolutions entry is converged, not drifted: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock restored byte-for-byte"
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "artifact pruned once the revert converges"
        );

        // Manifest drift: the user repointed the resolutions entry.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let pkg_text = tokio::fs::read_to_string(fx.pkg_path()).await.unwrap();
        tokio::fs::write(
            fx.pkg_path(),
            pkg_text.replace(
                &format!("file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
                "npm:1.3.1",
            ),
        )
        .await
        .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains("resolutions")),
            "{:?}",
            outcome.warnings
        );
        let pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert_eq!(
            pkg["resolutions"]["left-pad"],
            json!("npm:1.3.1"),
            "user-repointed entry left alone"
        );
        // The lock was still restored (independent fragment).
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
        // The manifest drift-skip keeps the artifact too.
        assert!(fx.tgz_path().exists(), "drift-skip must keep the artifact");
    }

    #[tokio::test]
    async fn revert_allowlist_fails_closed_on_foreign_files() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        for evil in ["../x", "Cargo.toml"] {
            entry.wiring.push(WiringRecord {
                file: evil.to_string(),
                kind: KIND_LOCK_ENTRY.to_string(),
                action: WiringAction::Rewritten,
                key: Some("whatever".to_string()),
                original: Some(json!(["pwned:"])),
                new: Some(json!(["pwned:"])),
            });
        }

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let allow = outcome
            .warnings
            .iter()
            .filter(|w| w.detail.contains("allowlist"))
            .count();
        assert_eq!(
            allow, 2,
            "every foreign file warned: {:?}",
            outcome.warnings
        );
        // The legitimate records still reverted both files; the foreign
        // paths were never created or touched.
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
        assert!(!fx.root().join("Cargo.toml").exists());
        assert!(!fx.root().parent().unwrap().join("x").exists());
    }

    // ── empty-wiring (reconstructed) revert guard ──────────────────────────

    /// Reshape a vendored entry into what `repair`'s no-ledger
    /// reconstruction persists: same uuid/artifact, EMPTY wiring. With
    /// nothing to replay, revert must refuse (fail-closed) while yarn.lock
    /// still resolves through the artifact — dry-run preview included —
    /// still remove a genuinely orphaned artifact, fail closed on an
    /// unreadable lock, and proceed when no lock exists at all.
    #[tokio::test]
    async fn empty_wiring_revert_guards_against_bricking_installs() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        let lock_vendored = tokio::fs::read(fx.lock_path()).await.unwrap();

        // Still referenced: refuse, artifact and lock untouched.
        for dry_run in [true, false] {
            let outcome = revert_yarn_berry(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must refuse");
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
                "{:?}",
                outcome.warnings
            );
            assert!(fx.tgz_path().exists(), "artifact survives the refusal");
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                lock_vendored,
                "lock untouched"
            );
        }

        // Unreadable lock (not UTF-8): undeterminable, fail closed.
        tokio::fs::write(fx.lock_path(), [0xff, 0xfe, b'x'])
            .await
            .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(!outcome.success, "unreadable-lock revert must refuse");
        assert!(fx.tgz_path().exists());

        // Re-locked away from the artifact AND the resolutions entry gone
        // (provably orphaned — package.json is probed too, see the
        // dangling-resolutions guard test): removal proceeds, replaying
        // nothing.
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        tokio::fs::write(fx.pkg_path(), &fx.pkg_bytes)
            .await
            .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!fx.tgz_path().exists(), "orphaned artifact removed");
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "empty wiring replays nothing"
        );

        // No lock and no resolutions reference: nothing can reference the
        // artifact — proceed.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        tokio::fs::write(fx.pkg_path(), &fx.pkg_bytes)
            .await
            .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!fx.tgz_path().exists(), "no lock, no reference");
    }

    /// A re-install or hand edit can copy our `file:` entry to a lock key
    /// the wiring never recorded. The recorded fragments then restore
    /// cleanly, but yarn still resolves through the artifact — deleting the
    /// uuid dir would fail every subsequent install on the missing tarball,
    /// silently. Must refuse, fail-closed (twin of npm_lock's post-restore
    /// probe).
    #[tokio::test]
    async fn revert_refuses_when_an_unrecorded_lock_entry_still_resolves_through_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // Duplicate the vendored entry under a key the wiring never recorded.
        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let resolution = text
            .lines()
            .find(|l| l.starts_with("  resolution: \"left-pad@file:"))
            .expect("the vendored lock must carry our resolution line");
        let copied = format!(
            "\n\"left-pad@npm:^1.3.0\":\n  version: 1.3.0\n{resolution}\n  languageName: node\n  linkType: hard\n"
        );
        tokio::fs::write(fx.lock_path(), format!("{text}{copied}"))
            .await
            .unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(
            !outcome.success,
            "must refuse while an unrecorded entry still resolves through the artifact: {:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_still_wired_revert_blocked"),
            "{:?}",
            outcome.warnings
        );
        assert!(
            fx.tgz_path().exists(),
            "the artifact must survive the refusal"
        );
    }

    /// #962: the user ran `yarn patch` / `yarn patch-commit -s` over the
    /// vendored package, so a `patch:` lock entry and dependency descriptor
    /// wrap the vendored tarball. Restoring the recorded entry would leave
    /// that wrapper naming a descriptor no entry resolves: every
    /// `yarn install --immutable` rejects the lock (YN0028). The revert must
    /// refuse BEFORE writing either file, on a dry run too.
    #[tokio::test]
    async fn revert_refuses_before_writing_when_a_user_yarn_patch_wraps_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let resolution = text
            .lines()
            .find_map(|l| l.strip_prefix("  resolution: \"left-pad@"))
            .and_then(|r| r.strip_suffix('"'))
            .expect("the vendored lock must carry our resolution line")
            .to_string();
        let wrapped = format!(
            "patch:left-pad@{}#~/.yarn/patches/left-pad-file-0d6d28.patch",
            resolution.replace(':', "%3A")
        );
        let lock = format!(
            "{text}\n\"left-pad@{wrapped}\":\n  version: 1.3.0\n  \
             resolution: \"left-pad@{wrapped}::version=1.3.0&hash=0d6d28\"\n  \
             languageName: node\n  linkType: hard\n"
        );
        tokio::fs::write(fx.lock_path(), &lock).await.unwrap();
        let pkg_text = tokio::fs::read_to_string(fx.pkg_path()).await.unwrap();
        let mut pkg: Value = serde_json::from_str(&pkg_text).unwrap();
        // yarn 4.18 `patch-commit -s` rewrites the dependency itself.
        pkg["dependencies"]["left-pad"] = Value::String(wrapped);
        let pkg_text = serde_json::to_string_pretty(&pkg).unwrap() + "\n";
        tokio::fs::write(fx.pkg_path(), &pkg_text).await.unwrap();

        for dry_run in [true, false] {
            let outcome = revert_yarn_berry(&entry, fx.root(), dry_run).await;
            assert!(
                !outcome.success,
                "dry_run={dry_run}: must refuse under a user `yarn patch`: {:?}",
                outcome.warnings
            );
            assert!(
                outcome.warnings.iter().any(|w| {
                    w.code == "vendor_lock_still_wired_revert_blocked"
                        && w.detail.contains("yarn patch")
                }),
                "dry_run={dry_run}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
                lock,
                "dry_run={dry_run}: yarn.lock untouched"
            );
            assert_eq!(
                tokio::fs::read_to_string(fx.pkg_path()).await.unwrap(),
                pkg_text,
                "dry_run={dry_run}: package.json untouched"
            );
            assert!(fx.tgz_path().exists(), "the artifact must survive");
        }
    }

    /// The user re-keys our resolutions entry (`"left-pad"` →
    /// `"left-pad@npm:1.3.0"`) without changing its `file:` value. The
    /// recorded key then reads as already-converged (Added record, key
    /// absent) and the lock restores cleanly — but package.json still
    /// resolves through the artifact; removing it would make every
    /// `yarn install` fail on the missing tarball. Must refuse, fail-closed.
    #[tokio::test]
    async fn revert_refuses_when_a_rekeyed_resolutions_entry_still_references_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let pkg_text = tokio::fs::read_to_string(fx.pkg_path()).await.unwrap();
        let rekeyed = pkg_text.replace("\"left-pad\": \"file:", "\"left-pad@npm:1.3.0\": \"file:");
        assert_ne!(rekeyed, pkg_text, "the re-key edit must hit");
        tokio::fs::write(fx.pkg_path(), &rekeyed).await.unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(
            !outcome.success,
            "must refuse while a re-keyed resolutions entry still references the artifact: {:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_still_wired_revert_blocked"),
            "{:?}",
            outcome.warnings
        );
        assert!(
            fx.tgz_path().exists(),
            "the artifact must survive the refusal"
        );
    }

    /// Empty-wiring (repair-reconstructed) entries: yarn resolves through
    /// package.json's resolutions value too, not just the lock — reverting
    /// while the resolutions entry still names the uuid dir would leave a
    /// dangling `file:` spec that fails every subsequent install. Must
    /// refuse even when yarn.lock provably no longer references the
    /// artifact.
    #[tokio::test]
    async fn empty_wiring_revert_refuses_while_resolutions_still_references_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        // Lock re-resolved away from the artifact; package.json untouched
        // (its resolutions entry still points into the uuid dir).
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();

        for dry_run in [true, false] {
            let outcome = revert_yarn_berry(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must refuse");
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
                "{:?}",
                outcome.warnings
            );
            assert!(fx.tgz_path().exists(), "artifact survives the refusal");
        }
    }

    /// Chmod `path` to `mode`, restoring 0o755 on drop so TempDir cleanup
    /// (and a panicking assert mid-test) never leaves an undeletable tree.
    #[cfg(unix)]
    struct ModeGuard(PathBuf);

    #[cfg(unix)]
    impl ModeGuard {
        fn set(path: &Path, mode: u32) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(path.to_path_buf())
        }
    }

    #[cfg(unix)]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path =
            std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(
            rc,
            0,
            "mkfifo(2) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    /// A FIFO planted as any of the three files this backend reads must
    /// fail fast instead of wedging vendor or revert forever in an
    /// `open(2)` waiting for a writer that never comes. Same
    /// `open_regular_file` guard class as the vendor siblings (npm_lock.rs,
    /// pnpm_lock.rs, lock_inventory/).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_files_fail_fast_instead_of_wedging_vendor_and_revert() {
        // Vendor halves: a FIFO as yarn.lock / .yarnrc.yml / package.json.
        let fx_lock = fixture().await;
        tokio::fs::remove_file(fx_lock.lock_path()).await.unwrap();
        mkfifo(&fx_lock.lock_path());

        let fx_rc = fixture().await;
        tokio::fs::remove_file(fx_rc.root().join(YARNRC))
            .await
            .unwrap();
        mkfifo(&fx_rc.root().join(YARNRC));

        let fx_pkg = fixture().await;
        tokio::fs::remove_file(fx_pkg.pkg_path()).await.unwrap();
        mkfifo(&fx_pkg.pkg_path());

        // Revert halves: vendor normally, then swap each wired file for a
        // FIFO before reverting.
        let fx_rl = fixture().await;
        let (_, entry_rl, _) = expect_done(fx_rl.vendor(false).await);
        let entry_rl = entry_rl.unwrap();
        tokio::fs::remove_file(fx_rl.lock_path()).await.unwrap();
        mkfifo(&fx_rl.lock_path());

        let fx_rp = fixture().await;
        let (_, entry_rp, _) = expect_done(fx_rp.vendor(false).await);
        let entry_rp = entry_rp.unwrap();
        tokio::fs::remove_file(fx_rp.pkg_path()).await.unwrap();
        mkfifo(&fx_rp.pkg_path());

        let deadline = std::time::Duration::from_secs(5);
        let all = async {
            (
                fx_lock.vendor(false).await,
                fx_rc.vendor(false).await,
                fx_pkg.vendor(false).await,
                revert_yarn_berry(&entry_rl, fx_rl.root(), false).await,
                revert_yarn_berry(&entry_rp, fx_rp.root(), false).await,
            )
        };
        let Ok((v_lock, v_rc, v_pkg, r_lock, r_pkg)) = tokio::time::timeout(deadline, all).await
        else {
            // On timeout the open is wedged in a `spawn_blocking` thread the
            // runtime waits for on shutdown; connect a non-blocking writer
            // to release it so the test can FAIL instead of hanging the
            // suite.
            use std::os::unix::fs::OpenOptionsExt;
            for path in [
                fx_lock.lock_path(),
                fx_rc.root().join(YARNRC),
                fx_pkg.pkg_path(),
                fx_rl.lock_path(),
                fx_rp.pkg_path(),
            ] {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path);
            }
            panic!("yarn-berry file reads must fail fast on FIFOs");
        };
        let detail = expect_refused(v_lock, "vendor_lockfile_missing");
        assert!(detail.contains("cannot read"), "{detail}");
        let detail = expect_refused(v_rc, "vendor_yarn_berry_cache_unsupported");
        assert!(detail.contains("cannot read"), "{detail}");
        expect_refused(v_pkg, "vendor_yarn_berry_manifest_unreadable");
        assert!(
            !r_lock.success,
            "revert must fail closed on an unreadable lock: {:?}",
            r_lock.warnings
        );
        assert!(
            fx_rl.tgz_path().exists(),
            "the artifact must survive the failed revert"
        );
        assert!(
            !r_pkg.success,
            "revert must fail closed on an unreadable package.json: {:?}",
            r_pkg.warnings
        );
        assert!(
            fx_rp.tgz_path().exists(),
            "the artifact must survive the failed revert"
        );
    }

    #[tokio::test]
    async fn revert_refuses_tampered_uuid_fail_closed() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.uuid = "../../escape".to_string();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(!outcome.success, "tampered uuid must fail closed");
    }

    /// Every remaining pre-write gate refuses BEFORE any project write:
    /// malformed coordinates, a non-berry lock (no `__metadata:`), a lock
    /// with no root `<name>@workspace:.` entry, an unparseable/non-object
    /// package.json, a non-object `resolutions` table, and a bundled-deps
    /// package (the shared pipeline's refusal bubbling verbatim).
    #[tokio::test]
    async fn pre_write_gates_refuse_and_leave_the_project_untouched() {
        // Coordinates guard: a non-npm purl never reaches the disk.
        let fx = fixture().await;
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_yarn_berry(
            "pkg:gem/left-pad@1.3.0",
            &fx.installed(),
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let detail = expect_refused(outcome, "unsafe_coordinates");
        assert!(detail.contains("pkg:gem/left-pad@1.3.0"), "{detail}");
        fx.assert_untouched().await;

        // No `__metadata:` block: not a yarn berry lockfile.
        let lock = B3_BEFORE_LOCK.replace("__metadata:\n  version: 8\n  cacheKey: 10c0\n\n", "");
        assert_ne!(lock, B3_BEFORE_LOCK, "the fixture edit must hit");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(detail.contains("__metadata"), "{detail}");
        fx.assert_untouched().await;

        // No root `<name>@workspace:.` entry: the locator cannot be built.
        let lock = B3_BEFORE_LOCK.replace(
            "vendor-spike@workspace:.",
            "vendor-spike@workspace:packages/a",
        );
        assert_ne!(lock, B3_BEFORE_LOCK, "the fixture edit must hit");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(detail.contains("@workspace:."), "{detail}");
        fx.assert_untouched().await;

        // Unparseable package.json.
        let fx = fixture_with("{\"name\":", B3_BEFORE_LOCK).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_yarn_berry_manifest_unreadable",
        );
        assert!(detail.contains("not parseable"), "{detail}");
        fx.assert_untouched().await;

        // Parseable but non-object root.
        let fx = fixture_with("[]", B3_BEFORE_LOCK).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_yarn_berry_manifest_unreadable",
        );
        assert!(detail.contains("root is not an object"), "{detail}");
        fx.assert_untouched().await;

        // `resolutions` present but not an object.
        let pkg = B3_BEFORE_PKG.replace("  }\n}", "  },\n  \"resolutions\": \"nope\"\n}");
        assert_ne!(pkg, B3_BEFORE_PKG, "the fixture edit must hit");
        let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("is not an object"), "{detail}");
        fx.assert_untouched().await;
    }

    /// An unrelated resolutions entry is skipped by the conflict scan and
    /// carried into the rewritten table alongside our new spec.
    #[tokio::test]
    async fn unrelated_resolutions_entry_is_kept_alongside_ours() {
        let pkg = B3_BEFORE_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"is-odd\": \"1.0.0\"\n  }\n}",
        );
        assert_ne!(pkg, B3_BEFORE_PKG, "the fixture edit must hit");
        let fx = fixture_with(&pkg, B3_BEFORE_LOCK).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());

        let pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert_eq!(
            pkg["resolutions"]["is-odd"],
            json!("1.0.0"),
            "unrelated entry kept"
        );
        assert_eq!(
            pkg["resolutions"]["left-pad"],
            json!(format!(
                "file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
            )),
            "our spec added beside it"
        );
    }

    /// Lock-scan shape guards: a key with no parseable `name@range`
    /// descriptor is skipped (not ours to touch), a multi-pattern key mixing
    /// the target name with another name refuses, and two entries resolving
    /// the same name@version refuse as ambiguous.
    #[tokio::test]
    async fn lock_scan_skips_unparseable_keys_and_refuses_ambiguous_targets() {
        // Unparseable key: skipped, vendor proceeds, block byte-untouched.
        const WEIRD_BLOCK: &str = "\"weird\":\n  version: 9.9.9\n  resolution: \"weird@npm:9.9.9\"\n  checksum: 10c0/aa\n  languageName: node\n  linkType: hard\n";
        let lock = format!("{B3_BEFORE_LOCK}\n{WEIRD_BLOCK}");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let text = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        assert!(
            text.contains(WEIRD_BLOCK),
            "unparseable block byte-untouched: {text}"
        );
        assert!(text.contains("left-pad@file:./"), "target still rewired");

        // A key mixing the target name with another descriptor's name
        // (per-pattern quoting — a comma inside ONE quoted key is a single
        // pattern and takes the plain-candidate path instead).
        let lock = B3_BEFORE_LOCK.replace(
            "\"left-pad@npm:1.3.0\":",
            "\"left-pad@npm:1.3.0\", \"is-odd@npm:1.0.0\":",
        );
        assert_ne!(lock, B3_BEFORE_LOCK, "the fixture edit must hit");
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("mixes"), "{detail}");
        fx.assert_untouched().await;

        // Two entries resolving the SAME name@version: ambiguous rewrite.
        let lock = format!(
            "{B3_BEFORE_LOCK}\n\"left-pad@npm:^1.3.0\":\n  version: 1.3.0\n  resolution: \"left-pad@npm:1.3.0\"\n  checksum: 10c0/aa\n  languageName: node\n  linkType: hard\n"
        );
        let fx = fixture_with(B3_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("multiple yarn.lock entries"), "{detail}");
        fx.assert_untouched().await;
    }

    /// Revert tolerates a deleted wired file (warn + restore the rest +
    /// prune the artifact) but fails CLOSED on a corrupt package.json,
    /// before the lock is touched.
    #[tokio::test]
    async fn revert_tolerates_missing_wired_files_and_fails_closed_on_corrupt_manifest() {
        // yarn.lock deleted: warn, restore package.json, prune the artifact.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let warning = outcome
            .warnings
            .iter()
            .find(|w| w.code == "vendor_lockfile_missing")
            .unwrap_or_else(|| panic!("expected the missing-lock warning: {:?}", outcome.warnings));
        assert!(warning.detail.contains(YARN_LOCK), "{}", warning.detail);
        assert_eq!(
            tokio::fs::read(fx.pkg_path()).await.unwrap(),
            fx.pkg_bytes,
            "package.json still restored"
        );
        assert!(
            !fx.tgz_path().exists(),
            "artifact pruned despite the missing lock"
        );

        // package.json deleted: warn, restore yarn.lock, prune the artifact.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx.pkg_path()).await.unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let warning = outcome
            .warnings
            .iter()
            .find(|w| w.code == "vendor_lockfile_missing")
            .unwrap_or_else(|| {
                panic!(
                    "expected the missing-manifest warning: {:?}",
                    outcome.warnings
                )
            });
        assert!(warning.detail.contains(PACKAGE_JSON), "{}", warning.detail);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "yarn.lock still restored"
        );
        assert!(
            !fx.tgz_path().exists(),
            "artifact pruned despite the missing manifest"
        );
        assert!(
            !fx.pkg_path().exists(),
            "the missing manifest is not resurrected"
        );

        // Corrupt package.json: fail closed BEFORE either file is written.
        // A lock restored around a `resolutions` entry still naming the
        // vendored tarball is a pair yarn re-resolves on the next install.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored_lock = tokio::fs::read(fx.lock_path()).await.unwrap();
        tokio::fs::write(fx.pkg_path(), b"{bad").await.unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(!outcome.success, "corrupt manifest must fail the revert");
        let error = outcome.error.as_deref().unwrap_or("");
        assert!(
            error.contains("not parseable JSON") && error.contains("nothing was reverted"),
            "{error}"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            vendored_lock,
            "the lock stays wired while the manifest cannot be edited"
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), b"{bad");
        assert!(
            fx.tgz_path().exists(),
            "artifact survives the failed revert"
        );

        // Once the manifest is repaired the same revert converges.
        tokio::fs::write(fx.pkg_path(), B3_AFTER_PKG).await.unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
        assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), fx.pkg_bytes);
        assert!(!fx.tgz_path().exists());
    }

    /// Write failures fail closed on unix: a read-only project root makes
    /// the vendor commit fail (unwinding the staged uuid dir) and the revert
    /// writes fail; a read-only `.socket/vendor/npm` makes the artifact
    /// removal fail — and a re-run converges once the permission is fixed.
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_write_failures_fail_closed_and_unstage() {
        if unsafe { libc::geteuid() } == 0 {
            return; // chmod is advisory for root — the failures never fire
        }

        // Vendor: commit_pair's package.json temp-write fails on the
        // read-only root (node_modules and .socket stay writable, so
        // staging + packing succeed); the fresh uuid dir is unwound.
        let fx = fixture().await;
        let guard = ModeGuard::set(fx.root(), 0o555);
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(!result.success, "a read-only root must fail the commit");
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write package.json"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        fx.assert_untouched().await;
        drop(guard);

        // Revert: the yarn.lock restore write fails first.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let guard = ModeGuard::set(fx.root(), 0o555);
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(!outcome.success, "read-only root must fail the lock write");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write yarn.lock"),
            "{:?}",
            outcome.error
        );
        assert!(
            fx.tgz_path().exists(),
            "the artifact must survive the failed revert"
        );
        drop(guard);

        // Revert with the lock hand-restored (converged — no lock write
        // happens): the package.json restore write fails instead.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        let guard = ModeGuard::set(fx.root(), 0o555);
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(!outcome.success, "read-only root must fail the pkg write");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write package.json"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "the converged lock is never rewritten"
        );
        assert!(fx.tgz_path().exists());
        drop(guard);

        // Revert with a read-only .socket/vendor/npm: the wiring restores,
        // the removal fails — and a re-run converges once perms are fixed.
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let guard = ModeGuard::set(&fx.root().join(".socket/vendor/npm"), 0o555);
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(!outcome.success, "a read-only parent must fail the removal");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot remove"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            tokio::fs::read(fx.pkg_path()).await.unwrap(),
            fx.pkg_bytes,
            "the wiring restore ran before the failed removal"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
        drop(guard);
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "the converged re-run is silent: {:?}",
            outcome.warnings
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the re-run converges and removes the uuid dir"
        );
    }

    /// Poisoned state.json wiring records are left alone with a drift
    /// warning: a record with no key, an unknown kind, and a non-object
    /// package.json root each warn without touching anything.
    #[test]
    fn revert_resolution_record_leaves_poisoned_records_alone() {
        let rec = |kind: &str, key: Option<&str>| WiringRecord {
            file: PACKAGE_JSON.to_string(),
            kind: kind.to_string(),
            action: WiringAction::Added,
            key: key.map(str::to_string),
            original: None,
            new: Some(json!("file:./x")),
        };
        let pristine = json!({"resolutions": {"left-pad": "file:./x"}});

        // No key.
        let mut pkg = pristine.clone();
        let mut changed = false;
        let mut warnings = Vec::new();
        revert_resolution_record(
            &mut pkg,
            &rec(KIND_RESOLUTION, None),
            UUID,
            true,
            &mut changed,
            &mut warnings,
        );
        assert!(!changed);
        assert_eq!(pkg, pristine, "left alone");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].code, "vendor_lock_entry_drifted");
        assert!(
            warnings[0].detail.contains("has no key"),
            "{}",
            warnings[0].detail
        );

        // Unknown kind.
        let mut pkg = pristine.clone();
        let mut changed = false;
        let mut warnings = Vec::new();
        revert_resolution_record(
            &mut pkg,
            &rec("bogus", Some("left-pad")),
            UUID,
            true,
            &mut changed,
            &mut warnings,
        );
        assert!(!changed);
        assert_eq!(pkg, pristine, "left alone");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].detail.contains("unknown wiring kind `bogus`"),
            "{}",
            warnings[0].detail
        );

        // Non-object package.json root.
        let mut pkg = json!([1]);
        let mut changed = false;
        let mut warnings = Vec::new();
        revert_resolution_record(
            &mut pkg,
            &rec(KIND_RESOLUTION, Some("left-pad")),
            UUID,
            true,
            &mut changed,
            &mut warnings,
        );
        assert!(!changed);
        assert_eq!(pkg, json!([1]), "left alone");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].detail.contains("root is not an object"),
            "{}",
            warnings[0].detail
        );
    }

    /// Takeover records (a user pin recorded as `original`) whose
    /// resolutions table or key was removed by the user warn + keep the
    /// artifact; a hand-restored pin reads as CONVERGED — silent, artifact
    /// pruned (the drift-keep liveness contract).
    #[tokio::test]
    async fn takeover_drift_warns_and_keeps_while_a_restored_pin_converges_silently() {
        let pkg_before = B3_BEFORE_PKG.replace(
            "  }\n}",
            "  },\n  \"resolutions\": {\n    \"left-pad\": \"1.3.0\"\n  }\n}",
        );

        // The whole resolutions table was removed since vendoring.
        let fx = fixture_with(&pkg_before, B3_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(fx.pkg_path(), B3_BEFORE_PKG)
            .await
            .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("no longer exists")),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact, "drift-skip keeps the artifact");
        assert!(fx.tgz_path().exists());
        let pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert!(
            pkg.get("resolutions").is_none(),
            "the recorded pin is NOT resurrected"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "the lock restore still ran (independent fragment)"
        );

        // The table is present but our key was removed by the user.
        let fx = fixture_with(&pkg_before, B3_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let mut pkg: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        pkg["resolutions"] = json!({"is-odd": "1.0.0"});
        tokio::fs::write(fx.pkg_path(), serde_json::to_vec_pretty(&pkg).unwrap())
            .await
            .unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("no longer exists")),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact && fx.tgz_path().exists());
        let after: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert_eq!(
            after["resolutions"],
            json!({"is-odd": "1.0.0"}),
            "the user's table is left alone"
        );

        // The pin was hand-restored: converged, silent, artifact pruned.
        let fx = fixture_with(&pkg_before, B3_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let text = tokio::fs::read_to_string(fx.pkg_path()).await.unwrap();
        let healed = text.replace(
            &format!("file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
            "1.3.0",
        );
        assert_ne!(healed, text, "the hand-restore edit must hit");
        tokio::fs::write(fx.pkg_path(), &healed).await.unwrap();
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "a converged pin is silent: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock restored byte-for-byte"
        );
        assert!(!fx.tgz_path().exists(), "artifact pruned once converged");
        let after: Value =
            serde_json::from_slice(&tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap();
        assert_eq!(
            after["resolutions"]["left-pad"],
            json!("1.3.0"),
            "the hand-restored pin stays"
        );
    }

    /// `--preserve-state` (`keep_artifact`): the wiring restore runs, the
    /// artifact dir (tarball + marker) stays, `kept_artifact` stays false
    /// (reserved for drift-keeps) — and a later plain revert converges
    /// silently and prunes the artifact.
    #[tokio::test]
    async fn preserve_state_revert_restores_wiring_but_keeps_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let outcome = revert_yarn_berry_opts(
            &entry,
            fx.root(),
            RevertOpts {
                dry_run: false,
                keep_artifact: true,
            },
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "reserved for drift-keeps");
        assert_eq!(
            tokio::fs::read(fx.pkg_path()).await.unwrap(),
            fx.pkg_bytes,
            "the wiring restore ran"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
        assert!(fx.tgz_path().exists(), "artifact kept");
        assert!(
            fx.root()
                .join(format!(
                    ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
                ))
                .exists(),
            "marker kept"
        );

        // A later plain revert converges silently and prunes the artifact.
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "converged records are silent: {:?}",
            outcome.warnings
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// A failed vendor-marker write is a warning, never a failure: the
    /// marker is informational and the pair wiring must stand.
    #[tokio::test]
    async fn marker_write_failure_is_a_warning_not_a_failure() {
        let fx = fixture().await;
        // Staging only create_dir_all's the uuid dir (never wipes it), so a
        // DIRECTORY planted at the marker path survives staging and fails
        // the marker's atomic rename.
        let marker_path = fx.root().join(format!(
            ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
        ));
        tokio::fs::create_dir_all(&marker_path).await.unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "the wiring stands");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );

        // Both files were still wired normally (the B3 oracles hold).
        assert_eq!(
            tokio::fs::read_to_string(fx.pkg_path()).await.unwrap(),
            B3_AFTER_PKG
        );
        let (hash6, checksum) = fx.packed_berry_facts().await;
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            spike_after_lock(&hash6, &checksum)
        );
    }

    #[test]
    fn helper_grammar() {
        // Root workspace name extraction + berry field reads.
        let blocks = scan_blocks(B3_BEFORE_LOCK);
        assert_eq!(
            root_workspace_name(&blocks).as_deref(),
            Some("vendor-spike")
        );
        let meta = blocks.iter().find(|b| b.key == "__metadata").unwrap();
        assert_eq!(berry_field(&meta.lines, "cacheKey"), Some("10c0"));
        let lp = blocks
            .iter()
            .find(|b| b.key == "\"left-pad@npm:1.3.0\"")
            .unwrap();
        assert_eq!(berry_field(&lp.lines, "version"), Some("1.3.0"));
        assert_eq!(
            berry_field(&lp.lines, "resolution"),
            Some("left-pad@npm:1.3.0")
        );

        // A `resolutions:` line must not satisfy a `resolution` field read:
        // the prefix match leaves a leading `s`, and the `:` gate skips it.
        let collide: Vec<String> = ["\"k\":", "  resolutions: nope", "  resolution: \"y\""]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(berry_field(&collide, "resolution"), Some("y"));
        assert_eq!(berry_field(&collide, "resolutions"), Some("nope"));
    }

    /// Berry keys a dependency from a git remote by its URL, userinfo
    /// included. The gate's refusal names that entry without it, whichever
    /// caller reports it: the backend, or the takeover that asks before it
    /// restores a hosted pin.
    #[test]
    fn a_refusal_names_a_git_entry_without_the_credential_of_its_url() {
        let remote = "git+https://ci-user:s3cr3tT0kenValue123@git.corp.example/left-pad.git";
        let lock = format!(
            "\"left-pad@{remote}#v1.3.1\":\n  version: 1.3.1\n  \
             resolution: \"left-pad@{remote}#commit=d6d58dcd7e43ea56d7b5d038b6c51ed361bbc147\"\n  \
             checksum: 10c0/abc\n  languageName: node\n  linkType: hard\n"
        );
        let err = scan_berry_target(&scan_blocks(&lock), "left-pad", "1.3.0")
            .err()
            .expect("a git entry of the name is refused");
        let VendorOutcome::Refused { code, detail } = *err else {
            panic!("a refusal");
        };
        assert_eq!(code, "vendor_override_conflict");
        assert!(!detail.contains("s3cr3tT0kenValue123"), "{detail}");
        assert!(
            detail.contains("git+https://<redacted>@git.corp.example/left-pad.git#v1.3.1"),
            "{detail}"
        );
    }

    /// Yarn 4 locks a URL as `package.json` writes it, and a password can
    /// hold a character at which a URL quoted in prose is taken to end
    /// (`|`, a space): the redactor of prose stops there, short of the `@`.
    /// The gate holds the key as a value, so it shows it redacted as one.
    /// A key that holds no URL is quoted byte for byte.
    #[test]
    fn a_refusal_hides_a_password_at_which_a_url_in_prose_ends() {
        const SECRET: &str = "s3cr3tT0kenValue123";
        let entry = |key: &str, version: &str| {
            format!(
                "\"{key}\":\n  version: {version}\n  resolution: \"{key}\"\n  \
                 checksum: 10c0/abc\n  languageName: node\n  linkType: hard\n"
            )
        };
        let detail_of = |lock: String| {
            let err = scan_berry_target(&scan_blocks(&lock), "left-pad", "1.3.0")
                .err()
                .expect("an entry of the name that is not the registry's is refused");
            let VendorOutcome::Refused { code, detail } = *err else {
                panic!("a refusal");
            };
            assert_eq!(code, "vendor_override_conflict");
            detail
        };
        // `, ` also splits the key into two descriptors, so that row is
        // the gate's other refusal of a URL key ("mixes").
        for odd in ["|", "]", "}", "<", ">", "`", " ", ", "] {
            let key = format!(
                "left-pad@git+https://ci-user:pa{odd}{SECRET}@git.corp.example/left-pad.git#v1.3.1"
            );
            let detail = detail_of(entry(&key, "1.3.1"));
            assert!(!detail.contains(SECRET), "{odd:?}: {detail}");
            assert!(
                detail.contains(
                    "`\"left-pad@git+https://<redacted>@git.corp.example/left-pad.git#v1.3.1\"`"
                ),
                "{odd:?}: {detail}"
            );
        }
        // A tarball URL: the userinfo and the secret query value go, and
        // the key's closing quote stays.
        let key = format!(
            "left-pad@https://ci-user:pa|{SECRET}@git.corp.example/left-pad-1.3.1.tgz?token={SECRET}"
        );
        let detail = detail_of(entry(&key, "1.3.1"));
        assert!(!detail.contains(SECRET), "{detail}");
        assert!(
            detail.contains(
                "`\"left-pad@https://<redacted>@git.corp.example/left-pad-1.3.1.tgz?token=<redacted>\"`"
            ),
            "{detail}"
        );
        // Two descriptors of one commit share an entry: both are cut.
        let remote = format!("git+https://ci-user:pa|{SECRET}@git.corp.example/left-pad.git");
        let key = format!("left-pad@{remote}#commit=abc, left-pad@{remote}#v1.3.1");
        let detail = detail_of(entry(&key, "1.3.1"));
        assert!(!detail.contains(SECRET), "{detail}");
        let shown = "git+https://<redacted>@git.corp.example/left-pad.git";
        assert!(
            detail.contains(&format!(
                "`\"left-pad@{shown}#commit=abc, left-pad@{shown}#v1.3.1\"`"
            )),
            "{detail}"
        );
        // An ssh login name is no secret, in a key as in prose.
        let key = "left-pad@git+ssh://git@git.corp.example/left-pad.git#v1.3.1";
        let detail = detail_of(entry(key, "1.3.1"));
        assert!(detail.contains(&format!("`\"{key}\"`")), "{detail}");
        // No URL in the key: another version of the name from the registry.
        let detail = detail_of(entry("left-pad@npm:^1.2.0", "1.2.0"));
        assert!(
            detail.contains("also resolves left-pad@1.2.0 (`\"left-pad@npm:^1.2.0\"`)"),
            "{detail}"
        );
    }

    /// The vendored backend splits berry keys with the ONE berry splitter
    /// (`split_berry_key_patterns`, which the redirect and the lock
    /// inventory's `berry_entries` use). The classic splitter reads berry's
    /// single outer quote pair as one pattern, so a multi-descriptor key
    /// would look like a single `left-pad` / `a` descriptor: the mixed-name
    /// refusal would never fire, and an alias sharing the real package's
    /// block would go unseen.
    #[test]
    fn multi_descriptor_berry_keys_split_like_every_other_reader() {
        let block = |key: &str, version: &str| {
            format!(
                "{key}:\n  version: {version}\n  resolution: \"left-pad@npm:{version}\"\n  \
                 checksum: 10c0/abc\n  languageName: node\n  linkType: hard\n"
            )
        };
        // Real name + alias in one block: mixed descriptors, refused.
        let lock = block("\"left-pad@npm:1.3.0, lp@npm:left-pad@1.3.0\"", "1.3.0");
        let err = scan_berry_target(&scan_blocks(&lock), "left-pad", "1.3.0")
            .err()
            .expect("mixed key refused");
        let VendorOutcome::Refused { code, detail } = *err else {
            panic!("a refusal");
        };
        assert_eq!(code, "vendor_override_conflict");
        assert!(detail.contains("mixes `left-pad`"), "{detail}");
        let lock = block("\"a@npm:^1.0.0, b@npm:^1.0.0\"", "1.0.0");
        assert!(scan_berry_target(&scan_blocks(&lock), "b", "1.0.0").is_err());
        // Two ranges of one name in one quoted key: the single target.
        let lock = block("\"left-pad@npm:^1.3.0, left-pad@npm:~1.3.0\"", "1.3.0");
        let scan = scan_berry_target(&scan_blocks(&lock), "left-pad", "1.3.0").unwrap();
        assert_eq!(scan.target, Some((0, false)));
        assert!(scan.alias_keys.is_empty());
        // The splitters agree with the entry model discovery reads.
        let entries = crate::vendor::lock_inventory::yarn::berry_entries(&lock).entries;
        assert_eq!(
            entries[0].patterns,
            split_berry_key_patterns(&scan_blocks(&lock)[0].key)
        );
        // A quoted single-pattern root workspace key still names the root.
        let root = "\"app@workspace:.\":\n  version: 0.0.0-use.local\n  \
                    resolution: \"app@workspace:.\"\n";
        assert_eq!(
            root_workspace_name(&scan_blocks(root)).as_deref(),
            Some("app")
        );
    }

    /// An EMPTY workspace ident (`"@workspace:."` — a root package.json with
    /// no `name`) must never satisfy the root-workspace probe: the extracted
    /// name is embedded verbatim in the vendored `file:` locator, and an
    /// empty ident there would emit a lock key/resolution yarn cannot parse.
    /// The probe skips it — still finding a later named root — and with no
    /// named root at all the vendor path refuses fail-closed before any
    /// write.
    #[tokio::test]
    async fn empty_workspace_ident_is_skipped_and_vendor_refuses() {
        // Unit: the empty ident is skipped, not returned as "".
        let empty_only = B3_BEFORE_LOCK.replace("vendor-spike@workspace:.", "@workspace:.");
        assert_eq!(root_workspace_name(&scan_blocks(&empty_only)), None);

        // Skipping means the scan CONTINUES: a later named root still wins.
        let empty_then_named = format!(
            "{empty_only}\n\"vendor-spike@workspace:.\":\n  version: 0.0.0-use.local\n  \
             resolution: \"vendor-spike@workspace:.\"\n  languageName: unknown\n  \
             linkType: soft\n"
        );
        assert_eq!(
            root_workspace_name(&scan_blocks(&empty_then_named)).as_deref(),
            Some("vendor-spike")
        );

        // E2E: with only the empty-ident root, vendoring refuses fail-closed
        // (same gate as a lock with no workspace entry at all) and the
        // project stays byte-untouched.
        let fx = fixture_with(B3_BEFORE_PKG, &empty_only).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(detail.contains("@workspace:."), "{detail}");
        fx.assert_untouched().await;
    }

    /// `--preserve-state` with a repair-reconstructed (empty-wiring) entry:
    /// both deletion-protecting probes (yarn.lock AND package.json) must be
    /// SKIPPED — a preserve-state revert deletes nothing — so the revert
    /// completes as a successful no-op with lock, package.json and artifact
    /// intact. Dry-run preview included.
    #[tokio::test]
    async fn empty_wiring_preserve_state_revert_skips_the_deletion_refusal() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        let lock_vendored = tokio::fs::read(fx.lock_path()).await.unwrap();
        let pkg_vendored = tokio::fs::read(fx.root().join(PACKAGE_JSON)).await.unwrap();

        for dry_run in [true, false] {
            let outcome = revert_yarn_berry_opts(
                &entry,
                fx.root(),
                RevertOpts {
                    dry_run,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(
                outcome.success,
                "dry_run={dry_run}: preserve-state deletes nothing, so the \
                 deletion guards must not fire: {:?}",
                outcome.error
            );
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert!(!outcome.kept_artifact, "preserve-state is not a drift-keep");
            assert!(fx.tgz_path().exists(), "artifact kept");
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                lock_vendored,
                "empty wiring replays nothing"
            );
            assert_eq!(
                tokio::fs::read(fx.root().join(PACKAGE_JSON)).await.unwrap(),
                pkg_vendored,
                "package.json untouched"
            );
        }
    }

    /// yarn 4.0.x: a lock whose checksums are spelled bare (yarn
    /// 4.0.0–4.0.2 at cacheKey `10c0`) gets the vendored entry's checksum
    /// spelled bare too — byte-exact against the B3 after-lock with
    /// every checksum de-prefixed. The prefixed spelling makes the
    /// fresh-checkout `yarn install --immutable` fail with YN0028.
    #[tokio::test]
    async fn yarn40_bare_checksum_lock_gets_a_bare_vendored_checksum() {
        let bare_before = B3_BEFORE_LOCK.replace("checksum: 10c0/", "checksum: ");
        let fx = fixture_with(B3_BEFORE_PKG, &bare_before).await;
        let (result, _entry, _warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let (hash6, checksum) = fx.packed_berry_facts().await;
        let written = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        assert_eq!(
            written,
            spike_after_lock(&hash6, &checksum).replace("checksum: 10c0/", "checksum: ")
        );
        // Idempotent: the re-run sees its own (bare) entry as in sync.
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "in-sync re-run writes nothing");
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            written
        );
    }

    /// `text` with every line break respelled CRLF (idempotent).
    fn crlf(text: &str) -> String {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    }

    /// The Windows shape — yarn writes a new `yarn.lock` and the
    /// `package.json` it first pretty-prints with `os.EOL` (CRLF) — plus a
    /// BOM and a missing trailing newline: vendoring keeps each file's
    /// layout (the B3 LF oracle bytes in that layout), the ledger
    /// records terminator-free lines, the re-run is in sync, and revert
    /// lands byte-exactly on the pre-vendor files.
    #[tokio::test]
    async fn crlf_bom_and_newline_shapes_vendor_and_revert_byte_exact() {
        for (label, pkg_shape, lock_shape) in [
            (
                "crlf",
                crlf as fn(&str) -> String,
                crlf as fn(&str) -> String,
            ),
            (
                "bom+crlf",
                (|t: &str| format!("\u{feff}{}", crlf(t))) as fn(&str) -> String,
                (|t: &str| format!("\u{feff}{}", crlf(t))) as fn(&str) -> String,
            ),
            (
                "bom+lf pkg, lf lock",
                (|t: &str| format!("\u{feff}{t}")) as fn(&str) -> String,
                (|t: &str| t.to_string()) as fn(&str) -> String,
            ),
            (
                "crlf pkg without final newline, crlf lock",
                (|t: &str| crlf(t.strip_suffix('\n').unwrap())) as fn(&str) -> String,
                crlf as fn(&str) -> String,
            ),
        ] {
            let pkg_before = pkg_shape(B3_BEFORE_PKG);
            let lock_before = lock_shape(B3_BEFORE_LOCK);
            let fx = fixture_with(&pkg_before, &lock_before).await;
            let (result, entry, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{label}: {:?}", result.error);
            assert!(
                warnings
                    .iter()
                    .all(|w| w.code == "vendor_prebuilt_downloaded"),
                "{label}: {warnings:?}"
            );
            let entry = entry.expect("a ledger entry");

            let (hash6, checksum) = fx.packed_berry_facts().await;
            assert_eq!(
                tokio::fs::read_to_string(fx.pkg_path()).await.unwrap(),
                pkg_shape(B3_AFTER_PKG),
                "{label}: package.json keeps its layout"
            );
            assert_eq!(
                tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
                lock_shape(&spike_after_lock(&hash6, &checksum)),
                "{label}: yarn.lock keeps its line endings and BOM"
            );
            // Ledger lines carry no terminators, whatever the file's ending.
            let lock_rec = entry
                .wiring
                .iter()
                .find(|w| w.kind == KIND_LOCK_ENTRY)
                .unwrap();
            for v in [&lock_rec.original, &lock_rec.new] {
                let text = serde_json::to_string(v).unwrap();
                assert!(!text.contains("\\r"), "{label}: {text}");
            }
            assert_eq!(
                lock_rec.original.as_ref().unwrap()[0],
                json!("\"left-pad@npm:1.3.0\":"),
                "{label}: the BOM never leaks into a recorded key"
            );

            let (pkg_wired, lock_wired) = (
                tokio::fs::read(fx.pkg_path()).await.unwrap(),
                tokio::fs::read(fx.lock_path()).await.unwrap(),
            );
            let (result, again, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{label}: {:?}", result.error);
            assert!(again.is_none(), "{label}: the re-run is in sync");
            assert_eq!(tokio::fs::read(fx.pkg_path()).await.unwrap(), pkg_wired);
            assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), lock_wired);

            let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
            assert!(outcome.success, "{label}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{label}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read(fx.pkg_path()).await.unwrap(),
                pkg_before.as_bytes(),
                "{label}: package.json restored byte-exactly"
            );
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                lock_before.as_bytes(),
                "{label}: yarn.lock restored byte-exactly"
            );
            assert!(!fx.tgz_path().exists(), "{label}: artifact removed");
        }
    }

    /// A manifest that is not in `JSON.stringify` form (inline arrays,
    /// `\u` escapes, exponent and oversized numbers, duplicate keys, one
    /// line, …) keeps every byte vendoring does not own: the vendored file
    /// is the original with the `resolutions` entry inserted, and the
    /// revert restores the original bytes. A re-serialized manifest
    /// reflowed the file and changed number values.
    #[tokio::test]
    async fn vendor_and_revert_change_only_the_resolutions_bytes_of_package_json() {
        use crate::vendor::test_support::{handwritten_manifests, sole_insertion};
        const VERSION: &str = "  \"version\": \"1.0.0\",\n";
        let mut cases = handwritten_manifests(B3_BEFORE_PKG);
        // A `resolutions` table the user already had stays theirs.
        for (tag, table) in [
            ("existing-resolutions", "{ \"zzz\": \"1.0.0\" }"),
            (
                "existing-block-resolutions",
                "{\n    \"zzz\": \"1.0.0\"\n  }",
            ),
            ("empty-resolutions", "{}"),
            ("empty-padded-resolutions", "{ }"),
        ] {
            cases.push((
                tag,
                B3_BEFORE_PKG.replace(VERSION, &format!("{VERSION}  \"resolutions\": {table},\n")),
            ));
        }
        for (tag, before) in cases {
            let fx = fixture_with(&before, B3_BEFORE_LOCK).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            let vendored = tokio::fs::read(fx.pkg_path()).await.unwrap();
            let added = sole_insertion(before.as_bytes(), &vendored).unwrap_or_else(|| {
                panic!(
                    "{tag}: vendoring changed bytes it does not own:\n{}",
                    String::from_utf8_lossy(&vendored)
                )
            });
            let added = String::from_utf8(added).unwrap();
            assert!(
                added.contains("\"left-pad\"") && added.contains(UUID),
                "{tag}: {added}"
            );
            let doc = parse_json_manifest(&vendored).unwrap();
            assert_eq!(
                doc["resolutions"]["left-pad"],
                format!("file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
                "{tag}"
            );

            let outcome = revert_yarn_berry(&entry.unwrap(), fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert_eq!(
                String::from_utf8(tokio::fs::read(fx.pkg_path()).await.unwrap()).unwrap(),
                before,
                "{tag}: package.json byte-restored"
            );
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                fx.lock_bytes,
                "{tag}: yarn.lock byte-restored"
            );
        }
    }

    /// Who created `resolutions` is recorded in the ledger: an entry from a
    /// release that did not record it keeps that release's rule, under
    /// which the emptied table goes whoever wrote it.
    #[tokio::test]
    async fn revert_of_an_entry_without_the_table_flag_drops_the_emptied_resolutions() {
        const VERSION: &str = "  \"version\": \"1.0.0\",\n";
        let before =
            B3_BEFORE_PKG.replace(VERSION, &format!("{VERSION}  \"resolutions\": {{}},\n"));
        let fx = fixture_with(&before, B3_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        assert_eq!(
            entry.pnpm.as_ref().map(|meta| meta.created_overrides_table),
            Some(false),
            "the table was the project's"
        );
        entry.pnpm = None;
        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(fx.pkg_path()).await.unwrap(),
            B3_BEFORE_PKG
        );
    }

    /// A lock or manifest mixing CRLF and LF (or holding a bare CR) has no
    /// single line ending to keep: vendoring refuses before any write, with
    /// a code and a detail naming the file and the `yarn install` remedy.
    #[tokio::test]
    async fn mixed_line_endings_refuse_before_any_write() {
        let half = |t: &str| {
            let c = crlf(t);
            let at = c.rfind("\r\n").unwrap();
            format!("{}\n{}", &c[..at], &c[at + 2..])
        };
        for (file, pkg, lock) in [
            (YARN_LOCK, B3_BEFORE_PKG.to_string(), half(B3_BEFORE_LOCK)),
            (
                YARN_LOCK,
                B3_BEFORE_PKG.to_string(),
                B3_BEFORE_LOCK.replacen("proceed with", "proceed\rwith", 1),
            ),
            (PACKAGE_JSON, half(B3_BEFORE_PKG), crlf(B3_BEFORE_LOCK)),
        ] {
            let fx = fixture_with(&pkg, &lock).await;
            let detail = expect_refused(
                fx.vendor(false).await,
                "vendor_yarn_berry_mixed_line_endings",
            );
            assert!(
                detail.starts_with(file) && detail.contains("yarn install"),
                "{file}: {detail}"
            );
            fx.assert_untouched().await;
        }
    }

    /// The takeover preflight raises exactly the project-level refusal the
    /// backend raises (same code, same detail) — the hosted→vendored
    /// takeover relies on it to refuse BEFORE reverting the hosted redirect
    /// — and stays silent on a supported pair (CRLF included) and on a
    /// project whose npm flavor is not yarn berry.
    #[tokio::test]
    async fn takeover_preflight_raises_the_backends_project_refusals() {
        let half = |t: &str| {
            let c = crlf(t);
            let at = c.rfind("\r\n").unwrap();
            format!("{}\n{}", &c[..at], &c[at + 2..])
        };
        for (label, pkg, lock, yarnrc) in [
            (
                "mixed lock",
                crlf(B3_BEFORE_PKG),
                half(B3_BEFORE_LOCK),
                None,
            ),
            (
                "mixed package.json",
                half(B3_BEFORE_PKG),
                crlf(B3_BEFORE_LOCK),
                None,
            ),
            (
                "compressionLevel",
                crlf(B3_BEFORE_PKG),
                crlf(B3_BEFORE_LOCK),
                Some("nodeLinker: node-modules\r\ncompressionLevel: 9\r\n"),
            ),
        ] {
            let fx = fixture_with(&pkg, &lock).await;
            if let Some(rc) = yarnrc {
                tokio::fs::write(fx.root().join(YARNRC), rc).await.unwrap();
            }
            let (code, detail) = yarn_berry_vendor_preflight(fx.root())
                .await
                .unwrap_or_else(|| panic!("{label}: the preflight must refuse"));
            let backend = expect_refused(fx.vendor(false).await, code);
            assert_eq!(detail, backend, "{label}: the backend's own detail");
            fx.assert_untouched().await;
        }
        for (label, pkg, lock) in [
            ("lf", B3_BEFORE_PKG.to_string(), B3_BEFORE_LOCK.to_string()),
            ("crlf", crlf(B3_BEFORE_PKG), crlf(B3_BEFORE_LOCK)),
            (
                "classic",
                B3_BEFORE_PKG.to_string(),
                "# yarn lockfile v1\n\n\n\"left-pad@1.3.0\":\n  version \"1.3.0\"\n".to_string(),
            ),
        ] {
            let fx = fixture_with(&pkg, &lock).await;
            assert_eq!(
                yarn_berry_vendor_preflight(fx.root()).await,
                None,
                "{label}: nothing to refuse"
            );
        }
    }

    /// #539 + Bugbot on #978: a lock-only yarn berry project configured
    /// for Plug'n'Play (explicit `nodeLinker: pnp`, or no `nodeLinker` —
    /// berry's default) has no `.pnp.*` loader yet, so the read-only flavor
    /// probe accepts it. The takeover preflight must still raise the PnP
    /// refusal `vendor_npm_any` would, before the hosted pin is restored.
    #[tokio::test]
    async fn preflight_refuses_a_lock_only_pnp_project() {
        for (label, rc) in [
            (
                "explicit pnp",
                "nodeLinker: pnp\nenableGlobalCache: false\n",
            ),
            ("default linker", "enableGlobalCache: false\n"),
        ] {
            let fx = fixture_with(B3_BEFORE_PKG, B3_BEFORE_LOCK).await;
            tokio::fs::write(fx.root().join(YARNRC), rc).await.unwrap();
            let (code, detail) = yarn_berry_vendor_preflight(fx.root())
                .await
                .unwrap_or_else(|| panic!("{label}: the preflight must refuse"));
            assert_eq!(code, "vendor_yarn_berry_unsupported", "{label}: {detail}");
            assert!(detail.contains("Plug'n'Play"), "{label}: {detail}");
            fx.assert_untouched().await;
        }
    }

    /// #629: both modes run ONE set of berry project gates, so the same
    /// project gets the same decision — the same gate, under each mode's
    /// code prefix, with the same detail — from the vendored preflight and
    /// the hosted rewriter's preflight (the vendored→hosted takeover's).
    #[tokio::test]
    async fn both_modes_take_the_same_project_gate_decision() {
        let half = |t: &str| {
            let c = crlf(t);
            let at = c.rfind("\r\n").unwrap();
            format!("{}\n{}", &c[..at], &c[at + 2..])
        };
        let lf_lock = B3_BEFORE_LOCK.to_string();
        let lf_pkg = B3_BEFORE_PKG.to_string();
        let no_key = lf_lock.replace("  cacheKey: 10c0\n", "");
        assert_ne!(no_key, lf_lock, "fixture carries a cacheKey line");
        for (label, pkg, lock, yarnrc, suffix) in [
            ("supported", lf_pkg.clone(), lf_lock.clone(), None, None),
            (
                "bom crlf",
                crlf(B3_BEFORE_PKG),
                format!("\u{feff}{}", crlf(B3_BEFORE_LOCK)),
                None,
                None,
            ),
            (
                "cacheKey 10",
                lf_pkg.clone(),
                lf_lock.replace("cacheKey: 10c0", "cacheKey: 10"),
                None,
                Some("cache_unsupported"),
            ),
            (
                "no cacheKey",
                lf_pkg.clone(),
                no_key,
                None,
                Some("cache_unsupported"),
            ),
            (
                "compressionLevel mixed",
                lf_pkg.clone(),
                lf_lock.clone(),
                Some("nodeLinker: node-modules\ncompressionLevel: mixed\n"),
                Some("cache_unsupported"),
            ),
            (
                "mixed lock",
                crlf(B3_BEFORE_PKG),
                half(B3_BEFORE_LOCK),
                None,
                Some("mixed_line_endings"),
            ),
            (
                "mixed package.json",
                half(B3_BEFORE_PKG),
                crlf(B3_BEFORE_LOCK),
                None,
                Some("mixed_line_endings"),
            ),
        ] {
            let fx = fixture_with(&pkg, &lock).await;
            if let Some(rc) = yarnrc {
                tokio::fs::write(fx.root().join(YARNRC), rc).await.unwrap();
            }
            let vendored = yarn_berry_vendor_preflight(fx.root()).await;
            let hosted =
                crate::patch::redirect::preflight_yarn_berry_hosted(&lock, Some(&pkg), yarnrc)
                    .err();
            match suffix {
                None => {
                    assert_eq!(vendored, None, "{label}: vendored passes");
                    assert!(hosted.is_none(), "{label}: hosted passes: {hosted:?}");
                }
                Some(suffix) => {
                    let (code, detail) =
                        vendored.unwrap_or_else(|| panic!("{label}: vendored refuses"));
                    let hosted = hosted.unwrap_or_else(|| panic!("{label}: hosted refuses"));
                    assert_eq!(code, format!("vendor_yarn_berry_{suffix}"), "{label}");
                    assert_eq!(
                        hosted.code,
                        format!("redirect_yarn_berry_{suffix}"),
                        "{label}"
                    );
                    assert_eq!(hosted.detail, detail, "{label}: one detail text");
                }
            }
        }
    }

    /// Revert never refuses on line endings. A lock mixed AFTER vendoring
    /// (an editor saving one line LF into a CRLF lock) restores the entry in
    /// the terminator of the block it replaces, every other byte kept; a
    /// BOM added to package.json since vendoring stays.
    #[tokio::test]
    async fn revert_keeps_foreign_line_endings_and_a_later_bom() {
        let fx = fixture_with(&crlf(B3_BEFORE_PKG), &crlf(B3_BEFORE_LOCK)).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let wired = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
        let mixed = wired.replacen("proceed with caution!\r\n", "proceed with caution!\n", 1);
        assert_ne!(mixed, wired, "the fixture edit must hit");
        tokio::fs::write(fx.lock_path(), &mixed).await.unwrap();
        let pkg = tokio::fs::read_to_string(fx.pkg_path()).await.unwrap();
        tokio::fs::write(fx.pkg_path(), format!("\u{feff}{pkg}"))
            .await
            .unwrap();

        let outcome = revert_yarn_berry(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
            crlf(B3_BEFORE_LOCK).replacen(
                "proceed with caution!\r\n",
                "proceed with caution!\n",
                1
            ),
            "the entry comes back CRLF; the foreign LF line stays LF"
        );
        assert_eq!(
            tokio::fs::read_to_string(fx.pkg_path()).await.unwrap(),
            format!("\u{feff}{}", crlf(B3_BEFORE_PKG)),
            "the resolutions entry is gone; the BOM added since stays"
        );
    }

    /// yarn 4.0.x spells `10c0` checksums bare, 4.1+ prefixed: a written
    /// entry follows the lock (an `--immutable` install rejects a respelled
    /// checksum with YN0028). A lock with no checksum keeps the prefix.
    #[test]
    fn checksum_spelling_follows_the_lock() {
        let prefixed = "10c0/abcdef";
        let entry = |c: &str| format!("\"x@npm:1.0.0\":\n  version: 1.0.0\n  checksum: {c}\n");
        let bare_lock = format!(
            "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n{}",
            entry("0123")
        );
        let prefixed_lock = bare_lock.replace("checksum: 0123", "checksum: 10c0/0123");
        assert!(lock_spells_bare_checksums(&bare_lock));
        assert!(lock_spells_bare_checksums(&bare_lock.replace('\n', "\r\n")));
        assert_eq!(checksum_in_lock_spelling(&bare_lock, prefixed), "abcdef");
        assert!(!lock_spells_bare_checksums(&prefixed_lock));
        assert_eq!(
            checksum_in_lock_spelling(&prefixed_lock, prefixed),
            prefixed
        );
        // Any prefixed entry means a 4.1+ lock.
        let mixed = format!("{bare_lock}\n{}", entry("10c0/9999"));
        assert!(!lock_spells_bare_checksums(&mixed));
        // No checksum at all: the modern prefixed form.
        let none = "__metadata:\n  version: 8\n  cacheKey: 10c0\n";
        assert_eq!(checksum_in_lock_spelling(none, prefixed), prefixed);
        // Deeper-indented `checksum:` text (a dependency named `checksum`)
        // is not an entry field.
        let nested = format!("{none}\n\"x@npm:1.0.0\":\n  dependencies:\n    checksum: 1.0.0\n");
        assert!(!lock_spells_bare_checksums(&nested));
    }

    // ── download-plan pre-flight parity ───────────────────────────────────

    /// `(the plan's verdict, the loop's own outcome)` for the fixture's
    /// package — the pre-flight first, since a successful vendor rewrites
    /// the project it would then read.
    async fn preflight_then_vendor(
        fx: &Fixture,
    ) -> (Result<(), &'static str>, Result<(), &'static str>) {
        let planned = preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)])
            .await
            .remove(0);
        let looped = match fx.vendor(false).await {
            VendorOutcome::Refused { code, .. } => Err(code),
            VendorOutcome::Done { .. } => Ok(()),
        };
        (planned, looped)
    }

    /// The vendor loop's download plan gates each package with this
    /// backend's own pre-flight (`preflight_packages`): the lock scanned
    /// and cache-gated, `.yarnrc.yml` and `package.json` read once, then
    /// the resolutions and target gates per package. Same code wherever the
    /// loop refuses, admitted wherever it vendors.
    #[tokio::test]
    async fn preflight_agrees_with_the_loop_on_every_pre_service_refusal() {
        let (planned, looped) =
            preflight_then_vendor(&fixture_with(B3_BEFORE_PKG, B3_BEFORE_LOCK).await).await;
        assert_eq!(
            (planned, looped),
            (Ok(()), Ok(())),
            "the plain fixture vendors"
        );

        let conflicting_pkg = r#"{
  "name": "vendor-spike",
  "dependencies": { "left-pad": "1.3.0" },
  "resolutions": { "left-pad": "^1.0.0" }
}
"#;
        let other_cache_key = B3_BEFORE_LOCK.replace("cacheKey: 10c0", "cacheKey: 10");
        let other_version = B3_BEFORE_LOCK.replace("1.3.0", "1.2.0");
        // The lock without its left-pad block at all.
        let absent = {
            let start = B3_BEFORE_LOCK.find("\"left-pad@npm:1.3.0\":").unwrap();
            let end = B3_BEFORE_LOCK
                .find("\"vendor-spike@workspace:.\":")
                .unwrap();
            format!("{}{}", &B3_BEFORE_LOCK[..start], &B3_BEFORE_LOCK[end..])
        };
        let no_workspace = B3_BEFORE_LOCK.replace(
            "\"vendor-spike@workspace:.\":",
            "\"vendor-spike@workspace:packages/x\":",
        );
        let cases: [(&str, &str, &str, &str); 5] = [
            (
                "other cacheKey",
                B3_BEFORE_PKG,
                &other_cache_key,
                "vendor_yarn_berry_cache_unsupported",
            ),
            (
                "user resolution",
                conflicting_pkg,
                B3_BEFORE_LOCK,
                "vendor_override_conflict",
            ),
            // Another version of the name is refused fail-closed as a
            // conflict (a bare-name resolution would move it too).
            (
                "other version of the name",
                B3_BEFORE_PKG,
                &other_version,
                "vendor_override_conflict",
            ),
            (
                "absent entry",
                B3_BEFORE_PKG,
                &absent,
                "vendor_lock_entry_not_found",
            ),
            (
                "no root workspace entry",
                B3_BEFORE_PKG,
                &no_workspace,
                "vendor_lockfile_version_unsupported",
            ),
        ];
        for (label, pkg, lock, code) in cases {
            let (planned, looped) = preflight_then_vendor(&fixture_with(pkg, lock).await).await;
            assert_eq!(looped, Err(code), "{label}: the loop's own refusal");
            assert_eq!(
                planned, looped,
                "{label}: the plan must refuse as the loop does"
            );
        }

        let fx = fixture().await;
        tokio::fs::write(
            fx.root().join(YARNRC),
            "nodeLinker: node-modules\ncompressionLevel: mixed\n",
        )
        .await
        .unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_yarn_berry_cache_unsupported"));
        assert_eq!(planned, looped, "a checksum-changing .yarnrc.yml knob");

        let fx = fixture().await;
        tokio::fs::remove_file(fx.pkg_path()).await.unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_yarn_berry_manifest_unreadable"));
        assert_eq!(planned, looped, "a missing project package.json");

        let fx = fixture().await;
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_lockfile_missing"));
        assert_eq!(planned, looped, "a missing lock");
    }
}

pub(crate) fn valid_berry_checksum(value: &str) -> bool {
    value
        .strip_prefix("10c0/")
        .is_some_and(|hash| hash.len() == 128 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}
