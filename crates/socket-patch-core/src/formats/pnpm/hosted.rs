//! The hosted planner: repoint every instance of a patched `name@version`
//! across a project's pnpm lock set at its Socket-hosted tarball, as
//! resolution splices over the [`super::grammar`] entries (the redirect
//! rewriter's pnpm leg).
//!
//! Only a lock's project documents are repointed. pnpm 11+'s env document
//! (config dependencies, the pinned package manager) stays as pnpm wrote
//! it: since 11.28.5 and 12.10.0 pnpm checks each of its tarballs against
//! the registry's metadata before it runs any command, whatever
//! `trustLockfile` says, and stops at one that differs
//! (`ERR_PNPM_BAD_CONFIG_DEP`, #2592). A release that document locks is
//! named in a warning instead ([`EnvCopy`]), as the vendored backend
//! names it (`vendor_config_dependency_unpatched`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use crate::patch::redirect::{full_name, DepOverride, FileEdit, RewriteResult, RewriteWarning};

use super::grammar as pnpm;
use super::lines::{parse_key_line, unquote_value};
use super::plan::{hosted_refuses_lock, match_hosted_key, planned_locks, KeyMatch, Target};

/// Whether `entry` resolves to exactly `artifact_url` — the per-instance
/// residual-gate predicate.
fn pnpm_resolves_to(entry: &pnpm::Entry<'_>, artifact_url: &str) -> bool {
    pnpm::resolution(entry).is_some_and(|r| r.tarball() == Some(artifact_url))
}

/// The first dependency of `fname@version` installed from a local file.
/// v13 records it directly on the matching package or one of its variants.
/// v9 records it in a separate snapshots section. A `link:` value may be
/// a peer provided by a workspace project and is left alone.
fn local_dependency(
    lock: &PnpmLockState<'_>,
    hits: &[usize],
    fname: &str,
    version: &str,
) -> Option<String> {
    if hits
        .first()
        .is_some_and(|&i| lock.entry(i).body.starts_with('{'))
    {
        return hits.iter().find_map(|&i| {
            let package = super::v13::decode(lock.entry(i).body).ok()?;
            let (dep, value) =
                super::v13::graph::find_reference(&package, &|_, v| v.starts_with("file:"))?;
            Some(format!("{dep}: {value}"))
        });
    }
    let text = &lock.text;
    let mut in_snapshots = false;
    let mut in_entry = false;
    for line in text.lines() {
        if !line.is_empty() && !line.starts_with([' ', '#']) {
            in_snapshots = line == "snapshots:";
            continue;
        }
        if !in_snapshots {
            continue;
        }
        if let Some((key, _, _)) = parse_key_line(line, 2) {
            in_entry = pnpm::hosted_suffix(key, fname, version).is_some();
        } else if in_entry {
            if let Some((dep, _, value)) = parse_key_line(line, 6) {
                let value = unquote_value(value);
                if value.starts_with("file:") {
                    return Some(format!("{dep}: {value}"));
                }
            }
        }
    }
    None
}

/// Whether `entry` resolves to a hosted patch's tarball: `artifact_url`
/// (the one this run was granted) or any URL in the patch server's path
/// shape, as `hosted::guidance::pnpm_hosted_pins` tells a hosted pin from
/// a tarball of the user's own.
fn names_a_patch(entry: &pnpm::Entry<'_>, artifact_url: &str) -> bool {
    pnpm::resolution(entry).is_some_and(|resolution| {
        resolution.tarball().is_some_and(|tarball| {
            tarball == artifact_url || crate::origin::hosted_shape_uuid(tarball).is_some()
        })
    })
}

/// How the env document of a pnpm lock holds a release the run has a patch
/// for. The planner leaves that document alone either way (see the module
/// docs) and says which it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EnvCopy {
    /// As pnpm locked it, from the registry: pnpm installs the published
    /// bytes ([`CONFIG_DEPENDENCY_UNPATCHED`]).
    Registry,
    /// Pinned to a hosted patch by a release that still repointed the env
    /// document: a current pnpm refuses the lock
    /// ([`CONFIG_DEPENDENCY_PINNED`]).
    Pinned,
}

/// Warning code: the patched release is locked in the env document of a
/// pnpm lock (a config dependency, or the pinned package manager), which
/// hosted mode does not repoint, so that copy keeps the registry's bytes.
pub(crate) const CONFIG_DEPENDENCY_UNPATCHED: &str = "redirect_pnpm_config_dependency_unpatched";

/// Warning code: the env document of a pnpm lock still pins the release to
/// a hosted patch, as releases before this rule wrote it. pnpm 11.28.5+
/// and 12.10.0+ refuse to run over that lock; the detail names the
/// rollback that restores the entry.
pub(crate) const CONFIG_DEPENDENCY_PINNED: &str = "redirect_pnpm_config_dependency_pinned";

/// The warning for one lock whose env document holds `fname@version` as
/// `copy`; `pinned_in_project` is whether the run pinned (or found pinned)
/// an entry of the release in that lock's project document.
fn env_copy_warning(
    lock: &str,
    fname: &str,
    version: &str,
    copy: EnvCopy,
    pinned_in_project: bool,
) -> RewriteWarning {
    const WHY: &str = "pnpm 11.28.5 and newer, and 12.10.0 and newer, check that document's \
                       tarballs against the registry before running any command \
                       (ERR_PNPM_BAD_CONFIG_DEP)";
    match copy {
        EnvCopy::Registry => {
            let outcome = if pinned_in_project {
                "the project's copy is pinned to the patch, and the copy pnpm installs from \
                 the env document keeps the registry's bytes"
            } else {
                "the project document of that lock has no registry entry of it, so nothing \
                 was pinned there and pnpm installs it from the registry, unpatched"
            };
            RewriteWarning {
                code: CONFIG_DEPENDENCY_UNPATCHED.into(),
                detail: format!(
                    "{fname}@{version} is locked in the env document of {lock} (a pnpm config \
                     dependency, or the pinned package manager), which hosted mode leaves as \
                     pnpm wrote it: {WHY}; {outcome}"
                ),
            }
        }
        EnvCopy::Pinned => {
            // The rollback is of the release, so it takes the project
            // document's pin with it, and the scan after it puts that back.
            let remedy = if pinned_in_project {
                "restores the registry entry in both documents; then re-run the scan, which \
                 pins the project's copy again and leaves the env document as pnpm wrote it"
            } else {
                "restores the registry entry; then re-run the scan, which leaves the env \
                 document as pnpm wrote it"
            };
            RewriteWarning {
                code: CONFIG_DEPENDENCY_PINNED.into(),
                detail: format!(
                    "the env document of {lock} (pnpm config dependencies, the pinned \
                     package manager) still pins {fname}@{version} to a hosted patch, as an \
                     earlier socket-patch release wrote it; {WHY}, so every pnpm command \
                     fails there. Run `socket-patch rollback pkg:npm/{fname}@{version}`, \
                     which {remedy}"
                ),
            }
        }
    }
}

/// The warnings for the env-document copies of `fname@version` (`copies`:
/// lock index, lock path, what that lock's env document holds). `pinned`
/// says, by lock index, whether the project document's entry is pinned;
/// `None` for a release the run refused in every lock, where only an
/// earlier release's pin is still to be named.
fn env_copy_warnings(
    copies: &[(usize, &String, EnvCopy)],
    fname: &str,
    version: &str,
    pinned: Option<&[bool]>,
) -> Vec<RewriteWarning> {
    let warning = |&(idx, lock, copy): &(usize, &String, EnvCopy)| {
        let pinned_in_project = match pinned {
            Some(pinned) => pinned[idx],
            None if copy == EnvCopy::Pinned => false,
            None => return None,
        };
        Some(env_copy_warning(
            lock,
            fname,
            version,
            copy,
            pinned_in_project,
        ))
    };
    copies.iter().filter_map(warning).collect()
}

/// One pnpm lock under rewrite. `text` is the lock as of the last
/// materialization; `pending` holds the resolution splices committed since,
/// in `text`'s byte coordinates, and `spliced` the entries they touch.
///
/// The logical (post-splice) lock is `text` with `pending` applied. Parsing
/// once and indexing is sound because a resolution splice never changes the
/// entry structure: the replaced range and its replacement are only
/// resolution-field material (6-space-indented `k: v` child lines of a block
/// resolution, or the `{…}` flow value after `    resolution:`), and no raw
/// newline can enter a value (`Resolution::rewrite` JSON-quotes whitespace).
/// So every column-0 line (the shrinkwrap-version sniff) and every entry
/// boundary line survives unchanged, and an entry no pending splice touched
/// has byte-identical key and body. An entry that WAS touched is re-read
/// only after materializing, so a later dep with the same name@version (a
/// duplicate override) sees the rewritten text exactly as before.
struct PnpmLockState<'f> {
    path: &'f String,
    text: Cow<'f, str>,
    early_shrinkwrap: bool,
    /// (key span, body span) per `packages:` entry of the project
    /// documents, in file order.
    entries: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
    /// The same for the env document's entries, which are read
    /// ([`Self::env_copy`]) and never spliced.
    env_entries: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
    /// Entry indices sorted by normalized (unquoted, `/`-stripped) key.
    sorted: Vec<usize>,
    pending: Vec<(std::ops::Range<usize>, String)>,
    spliced: HashSet<usize>,
    changed: bool,
}

impl<'f> PnpmLockState<'f> {
    fn new(path: &'f String, text: &'f str) -> Self {
        let mut state = PnpmLockState {
            path,
            text: Cow::Borrowed(text),
            early_shrinkwrap: hosted_refuses_lock(text),
            entries: Vec::new(),
            env_entries: Vec::new(),
            sorted: Vec::new(),
            pending: Vec::new(),
            spliced: Default::default(),
            changed: false,
        };
        state.reindex();
        state
    }

    fn reindex(&mut self) {
        let text: &str = &self.text;
        let base = text.as_ptr() as usize;
        let env: Vec<std::ops::Range<usize>> = pnpm::documents(text)
            .into_iter()
            .filter(|(_, kind)| *kind == pnpm::PnpmDocument::Env)
            .map(|(span, _)| span)
            .collect();
        // An entry is in the document its KEY line is in: one with an
        // empty body has its body offset on the next document's `---`.
        (self.env_entries, self.entries) = pnpm::entries(text)
            .iter()
            .map(|e| {
                let key_start = e.key.as_ptr() as usize - base;
                (
                    key_start..key_start + e.key.len(),
                    e.offset..e.offset + e.body.len(),
                )
            })
            .partition(|(key, _)| env.iter().any(|span| span.contains(&key.start)));
        let mut sorted: Vec<usize> = (0..self.entries.len()).collect();
        sorted.sort_by(|&a, &b| self.norm_key(a).cmp(self.norm_key(b)).then(a.cmp(&b)));
        self.sorted = sorted;
    }

    fn entry(&self, i: usize) -> pnpm::Entry<'_> {
        let (key, body) = &self.entries[i];
        pnpm::Entry {
            key: &self.text[key.clone()],
            body: &self.text[body.clone()],
            offset: body.start,
        }
    }

    /// The key as [`pnpm::suffix`] compares it.
    fn norm_key(&self, i: usize) -> &str {
        let key = pnpm::unquote(&self.text[self.entries[i].0.clone()]);
        key.strip_prefix('/').unwrap_or(key)
    }

    /// Entries whose key names `fname@version` (any suffix), in file order —
    /// the same set a full [`match_hosted_key`] scan of the logical lock
    /// yields.
    fn hits(&mut self, fname: &str, version: &str) -> Vec<usize> {
        let hits = self.lookup(fname, version, false);
        if hits.iter().any(|i| self.spliced.contains(i)) {
            self.materialize();
            return self.lookup(fname, version, false);
        }
        hits
    }

    /// The entries [`match_hosted_key`] matches as a registry instance or,
    /// with `rekeyed`, as a vendored rekey, found by their key prefixes.
    fn lookup(&self, fname: &str, version: &str, rekeyed: bool) -> Vec<usize> {
        let prefixes = match rekeyed {
            false => vec![
                format!("{fname}@{version}"),
                format!("{fname}/{version}"),
                // Routed through the patch server's named registry.
                format!("{fname}@{}", super::named_registries::ALIAS_PREFIX),
            ],
            true => vec![format!("{fname}@file:"), "file:".to_string()],
        };
        let mut out = Vec::new();
        for prefix in &prefixes {
            let start = self
                .sorted
                .partition_point(|&i| self.norm_key(i) < prefix.as_str());
            let rest = self.sorted[start..].iter();
            out.extend(rest.take_while(|&&i| self.norm_key(i).starts_with(prefix.as_str())));
        }
        out.sort_unstable();
        out.dedup();
        out.retain(|&i| {
            match_hosted_key(self.entry(i).key, fname, version)
                .is_some_and(|m| (m == KeyMatch::Rekeyed) == rekeyed)
        });
        out
    }

    /// How the env document holds `fname@version`, when it does. A
    /// splice never touches that document, so `pending` is not folded in.
    fn env_copy(&self, fname: &str, version: &str, artifact_url: &str) -> Option<EnvCopy> {
        let copies = self.env_entries.iter().filter_map(|(key, body)| {
            let entry = pnpm::Entry {
                key: &self.text[key.clone()],
                body: &self.text[body.clone()],
                offset: body.start,
            };
            pnpm::hosted_suffix(entry.key, fname, version)?;
            Some(if names_a_patch(&entry, artifact_url) {
                EnvCopy::Pinned
            } else {
                EnvCopy::Registry
            })
        });
        copies.max()
    }

    /// Fold `pending` into `text` and re-parse.
    fn materialize(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        #[cfg(debug_assertions)]
        let keys_before: Vec<String> = (0..self.entries.len())
            .map(|i| self.entry(i).key.to_string())
            .collect();
        let mut pending = std::mem::take(&mut self.pending);
        pending.sort_by_key(|(range, _)| range.start);
        let mut out = String::with_capacity(self.text.len());
        let mut cursor = 0usize;
        for (range, replacement) in pending {
            out.push_str(&self.text[cursor..range.start]);
            out.push_str(&replacement);
            cursor = range.end;
        }
        out.push_str(&self.text[cursor..]);
        self.text = Cow::Owned(out);
        self.spliced.clear();
        self.reindex();
        #[cfg(debug_assertions)]
        debug_assert_eq!(
            keys_before,
            (0..self.entries.len())
                .map(|i| self.entry(i).key.to_string())
                .collect::<Vec<_>>(),
            "a resolution splice changed the pnpm entry structure"
        );
    }

    fn into_rewritten(mut self) -> Option<(&'f String, String)> {
        if !self.changed {
            return None;
        }
        self.materialize();
        Some((self.path, self.text.into_owned()))
    }
}

pub(crate) fn plan_hosted(
    files: &BTreeMap<String, String>,
    overrides: &[DepOverride],
    result: &mut RewriteResult,
) {
    let npm: Vec<&DepOverride> = overrides.iter().filter(|o| o.ecosystem == "npm").collect();
    // A pnpm lock lives at the project root or at any nested path (e.g. Rush
    // repos keep them under `common/config/rush/`); every such files-map key
    // is rewritten under the same grammar, except the one of a
    // `pnpm-lock.yaml` / `shrinkwrap.yaml` pair pnpm never reads
    // ([`planned_locks`]). Deterministic order:
    // BTreeMap iterates keys sorted, so goldens are stable across every lock.
    let lock_keys = planned_locks(files);
    if npm.is_empty() || lock_keys.is_empty() {
        return;
    }
    let mut tar_locks = HashSet::new();
    for path in &lock_keys {
        let check = super::tar_project(&files[*path]);
        if matches!(check, Ok(Some(_))) {
            tar_locks.insert(path.as_str());
        }
        if let Err(why) = check {
            result
                .refused_pnpm_uuids
                .extend(npm.iter().map(|dep| dep.patch_uuid.clone()));
            result.warnings.push(RewriteWarning {
                code: "redirect_pnpm_unsupported_lock_key".into(),
                detail: format!("{path} {why}. No pnpm lock was changed."),
            });
            return;
        }
    }
    // Each lock is parsed and indexed ONCE; splices accumulate per lock and
    // are applied in one pass at the end (see `PnpmLockState`).
    let mut locks: Vec<PnpmLockState> = lock_keys
        .iter()
        .map(|k| PnpmLockState::new(k, &files[*k]))
        .collect();
    for dep in &npm {
        let fname = full_name(dep);
        let hits: Vec<Vec<usize>> = locks
            .iter_mut()
            .map(|lock| lock.hits(&fname, &dep.version))
            .collect();
        // The env document's copy of the release, per lock: never
        // repointed (see the module docs). It is named where the release
        // is pinned or found nowhere else; a release refused for a reason
        // of its own has only an earlier release's env pin named.
        let env_copies: Vec<(usize, &String, EnvCopy)> = locks
            .iter()
            .enumerate()
            .filter_map(|(idx, lock)| {
                let copy = lock.env_copy(&fname, &dep.version, &dep.artifact_url)?;
                Some((idx, lock.path, copy))
            })
            .collect();
        let refused_env_warnings = || env_copy_warnings(&env_copies, &fname, &dep.version, None);
        if let Some((lock, _)) = locks
            .iter()
            .zip(&hits)
            .find(|(lock, hits)| hits.iter().any(|&i| pnpm::pins_revision(&lock.entry(i))))
        {
            result.refused_pnpm_uuids.insert(dep.patch_uuid.clone());
            result.warnings.push(RewriteWarning {
                code: "redirect_pnpm_unsupported_lock_key".into(),
                detail: format!(
                    "The entry for {fname}@{} in {} {}. It was left unchanged in every lock.",
                    dep.version,
                    lock.path,
                    pnpm::REVISION_PIN
                ),
            });
            result.warnings.extend(refused_env_warnings());
            continue;
        }
        let unsafe_locks: Vec<_> = locks
            .iter()
            .zip(&hits)
            .filter(|(lock, hits)| lock.early_shrinkwrap && !hits.is_empty())
            .map(|(lock, _)| lock.path.as_str())
            .collect();
        if !unsafe_locks.is_empty() {
            result.refused_pnpm_uuids.insert(dep.patch_uuid.clone());
            result.warnings.push(RewriteWarning {
                code: "redirect_pnpm_legacy_lockfile_unsupported".into(),
                detail: format!("{} uses early pnpm 1 shrinkwrapVersion 3 without a supported minor version. Those installers discard hosted tarball URLs; {fname}@{} was left unchanged in every lock. Upgrade to a tested pnpm release (1.43.1 or newer) and regenerate the lock, or use `scan --mode agent` for installed-file patching.", unsafe_locks.join(", "), dep.version),
            });
            result.warnings.extend(refused_env_warnings());
            continue;
        }
        let Some(sha512) = dep.integrity.sha512.clone() else {
            result.warnings.push(RewriteWarning {
                code: "redirect_pnpm_missing_sha512".into(),
                detail: format!("{fname}@{} has no sha512 integrity", dep.version),
            });
            result.warnings.extend(refused_env_warnings());
            continue;
        };
        if dep.integrity.pnpm_tar_sha512.is_none()
            && locks
                .iter()
                .zip(&hits)
                .any(|(lock, hits)| !hits.is_empty() && tar_locks.contains(lock.path.as_str()))
        {
            result.refused_pnpm_uuids.insert(dep.patch_uuid.clone());
            result.warnings.push(RewriteWarning {
                code: "redirect_pnpm_missing_sha512".into(),
                detail: format!("{fname}@{} needs the verified uncompressed tar digest for lockfile.integrityTarget: tar", dep.version),
            });
            result.warnings.extend(refused_env_warnings());
            continue;
        }
        // Every peer instance must be redirected, including nested peer
        // contexts and the block resolutions emitted by pnpm 1–5.
        let mut matched_any = false;
        // The same, per lock.
        let mut matched = vec![false; locks.len()];
        // Per-lock rewrites are PLANNED first and committed only after the
        // residual gate below proves no instance of this dep escaped the
        // splice grammar in ANY lock — committing lock-by-lock as we go
        // would ship exactly the partial rewrite the gate exists to refuse.
        type Splice = (usize, std::ops::Range<usize>, String);
        let mut planned: Vec<(usize, Vec<Splice>, Vec<FileEdit>)> = Vec::new();
        let mut residuals: Vec<(&str, Vec<String>)> = Vec::new();
        // The locks in which the pin would leave a hosted package
        // depending on a local file, with that dependency.
        let mut local_dependencies: Vec<(&str, String)> = Vec::new();
        for (idx, (lock, hits)) in locks.iter().zip(&hits).enumerate() {
            let sha512 = if tar_locks.contains(lock.path.as_str()) {
                dep.integrity.pnpm_tar_sha512.as_ref().unwrap_or(&sha512)
            } else {
                &sha512
            };
            // (entry, byte range to replace, replacement text) per instance,
            // plus one FileEdit per instance keyed by the canonical instance
            // key — per-instance edits keep the revert ledger lossless when
            // several instances of one dep live in the same lock.
            let mut splices: Vec<Splice> = Vec::new();
            let mut instance_edits: Vec<FileEdit> = Vec::new();
            // Residual gate, judged per instance on its POST-splice body:
            // any instance of this exact name@version still resolving
            // somewhere other than the hosted artifact — in a spelling the
            // splice grammar cannot parse (e.g. an unbalanced peer suffix) —
            // makes this a partial rewrite. Shipping it would confirm and
            // VEX-attest the dep while dependents through the unmatched
            // instance keep installing the unpatched upstream tarball, so
            // the dep is refused instead.
            let mut leftover: Vec<String> = Vec::new();
            // Whether a splice makes a hosted pin of an instance that is
            // not one yet: one whose tarball already names a patch (a uuid
            // segment, which no registry tarball has) is re-pinned as it
            // was.
            let mut newly_hosted = false;
            for &i in hits {
                let entry = lock.entry(i);
                let suffix = pnpm::hosted_suffix(entry.key, &fname, &dep.version)
                    .expect("hits only holds entries naming this dep");
                let resolution = if Target::Hosted.repoints(suffix) {
                    pnpm::resolution(&entry)
                } else {
                    None
                };
                let Some(resolution) = resolution else {
                    if !pnpm_resolves_to(&entry, &dep.artifact_url) {
                        leftover.push(entry.key.to_string());
                    }
                    continue;
                };
                matched_any = true;
                matched[idx] = true;
                let original = &lock.text[resolution.range.clone()];
                let rebuilt = resolution.rewrite(sha512, Some(&dep.artifact_url));
                let rel =
                    resolution.range.start - entry.offset..resolution.range.end - entry.offset;
                let body = format!(
                    "{}{rebuilt}{}",
                    &entry.body[..rel.start],
                    &entry.body[rel.end..]
                );
                let after = pnpm::Entry {
                    key: entry.key,
                    body: &body,
                    offset: 0,
                };
                if !pnpm_resolves_to(&after, &dep.artifact_url) {
                    leftover.push(entry.key.to_string());
                }
                if rebuilt == original {
                    continue;
                }
                newly_hosted |= !resolution.tarball().is_some_and(|tarball| {
                    tarball
                        .split('/')
                        .any(crate::patch::path_safety::is_canonical_uuid)
                });
                instance_edits.push(FileEdit {
                    path: lock.path.clone(),
                    kind: "redirect_pnpm_resolution".into(),
                    action: "rewritten".into(),
                    key: Some(format!("{fname}@{}{suffix}", dep.version)),
                    original: Some(Value::String(original.to_string())),
                    new: Some(Value::String(rebuilt.clone())),
                });
                splices.push((i, resolution.range, rebuilt));
            }
            if !leftover.is_empty() {
                residuals.push((lock.path.as_str(), leftover));
                continue;
            }
            if newly_hosted {
                if let Some(local) = local_dependency(lock, hits, &fname, &dep.version) {
                    local_dependencies.push((lock.path.as_str(), local));
                }
            }
            if !splices.is_empty() {
                planned.push((idx, splices, instance_edits));
            }
        }
        // ANY residual anywhere refuses the dep across the WHOLE lock set —
        // nothing rewritten, nothing recorded, nothing confirmed: a rewrite
        // committed in one lock while another still resolves the dep
        // upstream would confirm the dep set-wide.
        if !residuals.is_empty() {
            result.refused_pnpm_uuids.insert(dep.patch_uuid.clone());
            for (lock_key, keys) in &residuals {
                let format = if super::v13::may_have_json(&files[*lock_key]) {
                    13
                } else {
                    9
                };
                result.warnings.push(RewriteWarning {
                    code: "redirect_pnpm_unsupported_lock_key".into(),
                    detail: format!(
                        "{fname}@{} still resolves through pnpm lock key(s) whose \
                         resolution the redirect grammar cannot repoint: {} in \
                         {lock_key}; the dep is left unredirected in EVERY lock \
                         (nothing rewritten, nothing confirmed) — regenerate the \
                         lock with a current pnpm (lockfileVersion {format}) and re-run",
                        dep.version,
                        keys.join(", ")
                    ),
                });
            }
            result.warnings.extend(refused_env_warnings());
            continue;
        }
        // pnpm 12.23 refuses a lock in which a package that is not local
        // depends on a local file, unless it can tie the workspace override
        // to that package (ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED). It cannot
        // for a package fetched from a hosted patch, which the pin makes
        // of this one, so every install would fail, frozen or not (#2263,
        // verified against pnpm 12.23.0). The dep is refused across the
        // whole lock set, as for a residual; the vendored backend refuses
        // the same pair from its side (`vendor::pnpm_lock`).
        if !local_dependencies.is_empty() {
            result.refused_pnpm_uuids.insert(dep.patch_uuid.clone());
            for (lock_key, local) in &local_dependencies {
                result.warnings.push(RewriteWarning {
                    code: "redirect_pnpm_local_dependency".into(),
                    detail: format!(
                        "{fname}@{} depends on a local package in {lock_key} (`{local}`). \
                         pnpm 12.23 and newer refuse a lock in which a package fetched \
                         from a hosted patch depends on a local file \
                         (ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED), so the dep is left \
                         unredirected in EVERY lock (nothing rewritten, nothing \
                         confirmed). If socket-patch vendored that dependency, move it \
                         to hosted mode as well (`socket-patch scan --mode hosted` takes \
                         it over) and re-run",
                        dep.version
                    ),
                });
            }
            result.warnings.extend(refused_env_warnings());
            continue;
        }
        for (idx, splices, mut instance_edits) in planned {
            let lock = &mut locks[idx];
            for (i, range, replacement) in splices {
                lock.spliced.insert(i);
                lock.pending.push((range, replacement));
            }
            lock.changed = true;
            result.edits.append(&mut instance_edits);
        }
        // The entry-not-found warning fires only when the dep matched in NO
        // pnpm lock across the whole set, not once per lock. A VENDORED dep
        // is named as such: `socket-patch vendor` removes the registry
        // resolution this grammar looks for (v9 respells the packages key
        // `<name>@file:.socket/vendor/…`; v5/v6 rekey it to a bare `file:`
        // key with a `name:` line), so the generic not-locked wording would
        // send users on a wild-goose `pnpm install` when the real path is a
        // mode switch. Fail-closed either way: nothing is rewritten for the
        // dep.
        //
        // A release an env document locks is named, per lock, beside a
        // pin of the project's entry or in place of "not found".
        let env_warnings = env_copy_warnings(&env_copies, &fname, &dep.version, Some(&matched));
        if !matched_any {
            // A rekey ([`KeyMatch::Rekeyed`]) is read from `text` without
            // folding `pending` in: a resolution splice never touches a key.
            let vendored = locks
                .iter()
                .any(|lock| !lock.lookup(&fname, &dep.version, true).is_empty());
            if vendored {
                result.warnings.push(RewriteWarning {
                    code: "redirect_pnpm_entry_vendored".into(),
                    detail: format!(
                        "{fname}@{} has no registry resolution because it is \
                         VENDORED (the lock resolves it to a \
                         file:.socket/vendor/… tarball); the hosted redirect \
                         does not apply — run `socket-patch vendor --revert` to \
                         restore the registry resolution, then re-run `scan \
                         --mode hosted`",
                        dep.version
                    ),
                });
                result.warnings.extend(refused_env_warnings());
            } else if !env_warnings.is_empty() {
                result.warnings.extend(env_warnings);
            } else {
                result.warnings.push(RewriteWarning {
                    code: "redirect_pnpm_entry_not_found".into(),
                    detail: format!("no resolution for {fname}@{}", dep.version),
                });
            }
        } else {
            result.warnings.extend(env_warnings);
        }
    }
    for lock in locks {
        if let Some((key, content)) = lock.into_rewritten() {
            result.files.insert(key.clone(), content);
        }
    }
}

/// Test-only reference for the residual gate: every instance of this exact
/// name@version in `content` that does not resolve to `artifact_url`.
/// Production judges the same predicate inline, per instance, on each
/// indexed hit's post-splice body in `plan_hosted`; snapshots and
/// other versions do not participate in resolution.
#[cfg(test)]
pub(crate) fn pnpm_unrewritten_instances(
    content: &str,
    fname: &str,
    version: &str,
    artifact_url: &str,
) -> Vec<String> {
    pnpm::entries(content)
        .into_iter()
        .filter_map(|entry| {
            pnpm::hosted_suffix(entry.key, fname, version)?;
            (!pnpm_resolves_to(&entry, artifact_url)).then(|| entry.key.to_string())
        })
        .collect()
}
