//! Read / write `<project_root>/go.mod` (and, for a module a workspace
//! shares, the `go.work` at the project root:
//! [`go_workspace::replace_host`](crate::vendor::go_workspace::replace_host))
//! for the project-local Go `replace`-redirect backend.
//!
//! `go.mod` is **not** TOML, so there is no `toml_edit` to lean on. This is a
//! small, line/block-aware editor that
//! preserves the rest of the file (comments, `require`/`exclude`/`retract`
//! directives, the user's own `replace`s) and only touches socket-owned
//! `replace` directives.
//!
//! ## Ownership model (no sidecar manifest)
//! A `replace` directive is *socket-owned* iff its right-hand side is a
//! filesystem path under one of the two socket-managed prefixes at the
//! project root:
//! `./.socket/go-patches/` (the `apply` redirect backend, [`ReplaceOwner::GoPatches`])
//! or `./.socket/vendor/golang/` (the `vendor` backend, [`ReplaceOwner::Vendor`]) —
//! or exactly a socket-hosted module `patch.socket.dev/gopatch/<uuid>`
//! ([`is_hosted_module_path`]; the `scan --mode hosted` backend,
//! [`ReplaceOwner::Hosted`]). Any other module-to-module replacement
//! (`=> example.com/fork v1.2.3`) or path is user-authored and is never
//! modified or removed. The prefix is the entire ownership signal; there is no
//! `managed.json`.
//!
//! At most one socket-owned `replace` exists per module: `ensure_replace_entry`
//! rewrites an existing socket-owned line of EITHER owner in place (this
//! cross-owner upsert is how `vendor` takes over an `apply` redirect), while
//! `drop_record_replace` removes only the directive of the record being
//! undone (its owner's, at its version) and `drop_replace_entry` only one
//! that points into the directory its caller is removing (so `apply`'s
//! reconcile can never prune a vendored module and vice versa, and the undo
//! of one record never takes the directive of another record of the
//! module).
//! Policy about *when* an owner may take over lives in the callers.
//!
//! ## Why `replace` (validated empirically)
//! A local-path `replace` target is **not** `go.sum` content-verified, so
//! patched bytes build cleanly under the default `-mod=readonly`. The directive
//! is keyed by *module + version*: a stale pin (the graph resolved a different
//! version) is silently ignored and the build links the UNPATCHED module —
//! hence the version cross-check in [`crate::patch::redirect::golang_local`].

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::patch::path_safety::is_canonical_uuid;

use crate::utils::fs::read_regular_to_string;
use crate::vendor::go_workspace::ReplaceHost;

/// Project-relative directory holding `apply`'s patched module copies. A
/// `replace` whose target path is under this prefix is owned by
/// [`ReplaceOwner::GoPatches`].
pub const GO_PATCHES_DIR: &str = ".socket/go-patches";

/// Project-relative directory holding `vendor`'s committed module copies
/// (`<GO_VENDOR_DIR>/<patch-uuid>/<module>@<version>`). A `replace` whose
/// target path is under this prefix is owned by [`ReplaceOwner::Vendor`].
pub(crate) const GO_VENDOR_DIR: &str = ".socket/vendor/golang";

/// Module-path namespace of Socket's hosted patched Go modules. A
/// module-to-module `replace` whose RIGHT-hand module path is this prefix
/// plus a canonical patch uuid ([`is_hosted_module_path`]) is owned by
/// [`ReplaceOwner::Hosted`] (`scan --mode hosted`). The
/// namespace is grant-free and content-addressed
/// (`patch.socket.dev/gopatch/<patch-uuid>`): one build-once artifact per
/// patch, fetchable anonymously over the standard GOPROXY protocol. This
/// prefix is the ONLY ownership signal for hosted directives (go.sum lines
/// carry no markers either), so the hosted rewriter refuses module paths the
/// server hands it outside this namespace.
pub const HOSTED_GO_MODULE_PREFIX: &str = "patch.socket.dev/gopatch/";

/// Which socket-managed backend owns a `replace` directive, classified by the
/// directive's target prefix (filesystem path or hosted module namespace).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceOwner {
    /// `apply`'s machine-local redirect copies under `.socket/go-patches/`.
    GoPatches,
    /// `vendor`'s committed copies under `.socket/vendor/golang/<uuid>/`.
    Vendor,
    /// `scan --mode hosted`'s module-to-module replaces onto
    /// [`HOSTED_GO_MODULE_PREFIX`] (no local bytes; go.sum pins integrity).
    Hosted,
}

/// Classify a `replace` target path: which socket backend owns it, or `None`
/// for a user-authored path. The two prefixes don't overlap, but `Vendor` is
/// tested first to keep the intent explicit (`.socket/vendor/golang/` is more
/// specific than a hypothetical future `.socket/` catch-all).
///
/// Anchored at the project root: the CLI only ever writes `./<dir>/…`, so a
/// user's replace onto another checkout's copy (`../sibling/.socket/…`, an
/// absolute path) is user-authored and never rewritten or dropped.
pub(crate) fn detect_owner(path: &str) -> Option<ReplaceOwner> {
    let norm = path.replace('\\', "/");
    let norm = norm.strip_prefix("./").unwrap_or(&norm);
    for (owner, dir) in [
        (ReplaceOwner::Vendor, GO_VENDOR_DIR),
        (ReplaceOwner::GoPatches, GO_PATCHES_DIR),
    ] {
        if norm.starts_with(&format!("{dir}/")) {
            return Some(owner);
        }
    }
    None
}

/// True iff `module` is exactly a Socket-hosted patched module in a shape
/// [`hosted_module_uuid`] accepts: `patch.socket.dev/gopatch/<canonical
/// lowercase uuid>`, optionally with a `/v<N>` (`N >= 2`) major suffix. Any
/// other path under the namespace is not ours.
pub fn is_hosted_module_path(module: &str) -> bool {
    hosted_module_uuid(module).is_some()
}

/// The (project-root-relative) `replace` target path for a copy that lives at
/// `<base_rel>/<module>@<version>`. Always `./`-prefixed and forward-slashed:
/// Go treats a replacement target as a *filesystem path* only when it begins
/// with `./`, `../`, or `/` (otherwise it is parsed as a module path), and
/// accepts forward slashes on every platform.
pub fn replace_target_path(base_rel: &str, module: &str, version: &str) -> String {
    format!("./{base_rel}/{module}@{version}")
}

/// One parsed `replace` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaceEntry {
    /// Left-hand-side module path.
    pub module: String,
    /// Left-hand-side version, or `None` for a version-less `replace M => ...`.
    pub version: Option<String>,
    /// Right-hand-side path, iff the replacement is a filesystem path
    /// (`None` for a module-to-module `=> mod ver` replacement).
    pub path: Option<String>,
    /// Right-hand-side module path, iff the replacement is module-to-module
    /// (`None` for a filesystem-path replacement).
    pub rhs_module: Option<String>,
    /// Right-hand-side version of a module-to-module replacement.
    pub rhs_version: Option<String>,
    /// Which socket backend owns this directive (`None` = user-authored).
    pub owner: Option<ReplaceOwner>,
}

impl ReplaceEntry {
    /// True iff the directive is socket-owned (either backend).
    pub fn socket_owned(&self) -> bool {
        self.owner.is_some()
    }

    /// True iff the directive's target is the project-relative directory
    /// `dir` or a path inside it. Either may carry the `./` Go requires of
    /// a filesystem target; separators are compared as [`detect_owner`]
    /// reads them.
    pub(crate) fn targets(&self, dir: &str) -> bool {
        let rel = |p: &str| {
            let p = p.replace('\\', "/");
            let p = p.strip_prefix("./").unwrap_or(&p);
            p.trim_end_matches('/').to_string()
        };
        let dir = rel(dir);
        !dir.is_empty()
            && self.path.as_deref().map(rel).is_some_and(|path| {
                path.strip_prefix(&dir)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }
}

/// Which socket-owned `replace` directives of one module a removal takes.
#[derive(Clone, Copy)]
pub(crate) enum Taken<'a> {
    /// Every directive this owner holds for the module.
    Owned(ReplaceOwner),
    /// Those whose target lies in this project-relative directory: the
    /// ones left dangling once the directory is removed.
    Into(&'a str),
    /// Those of one patch record: the ones `owner` holds for `version` of
    /// the module, wherever they point, and any into `dir`.
    Record {
        owner: ReplaceOwner,
        version: &'a str,
        dir: &'a str,
    },
}

impl Taken<'_> {
    pub(crate) fn takes(self, module: &str, entry: &ReplaceEntry) -> bool {
        let into = |dir| entry.socket_owned() && entry.targets(dir);
        entry.module == module
            && match self {
                Taken::Owned(owner) => entry.owner == Some(owner),
                Taken::Into(dir) => into(dir),
                Taken::Record {
                    owner,
                    version,
                    dir,
                } => {
                    (entry.owner == Some(owner) && entry.version.as_deref() == Some(version))
                        || into(dir)
                }
            }
    }
}

// ── public async API ─────────────────────────────────────────────────────────

/// Read the project's `replace` directives: those of the `go.work` in
/// effect when it sits at the project root (first: go reads them first),
/// then `go.mod`'s. Read-only; a missing/unreadable file yields none
/// (callers treat that as "no managed entries").
pub async fn read_replace_entries(project_root: &Path) -> Vec<ReplaceEntry> {
    let mut entries = Vec::new();
    let work = crate::vendor::go_workspace::root_work_file(project_root);
    for path in work.into_iter().chain([go_mod_path(project_root)]) {
        if let Ok(content) = read_regular_to_string(&path).await {
            entries.extend(parse_replace_entries(&content));
        }
    }
    entries
}

/// Resolved versions from the `require` directives, keyed by module path. Used
/// for the version cross-check (a socket `replace` pinned to a version the
/// module graph no longer selects is silently unused). `None` ⇒ no/unreadable
/// `go.mod` ⇒ skip the check (mirrors cargo's `read_locked_versions`).
pub async fn read_required_versions(project_root: &Path) -> Option<HashMap<String, String>> {
    let content = read_regular_to_string(&go_mod_path(project_root))
        .await
        .ok()?;
    Some(parse_required_versions(&content))
}

/// Upsert a socket-owned `replace <module> <version> => ./<base_rel>/<module>@<version>`,
/// where `base_rel` is the project-relative copy base (e.g. [`GO_PATCHES_DIR`],
/// or `<GO_VENDOR_DIR>/<uuid>` for vendor), into the file
/// [`go_workspace::replace_host`](crate::vendor::go_workspace::replace_host)
/// names: `go.mod`, or for a module the workspace rooted here shares, its
/// `go.work` (the same target text: it is relative to the project root
/// either way). Idempotent. An existing socket-owned line for `module` — of
/// EITHER owner — is rewritten in place (the cross-owner case is `vendor`
/// taking over an `apply` redirect). When the host is `go.work` and the
/// root is itself a module, its `go.mod` gets (or keeps) the same replace
/// ([`ReplaceHost::mirrors_root_go_mod`]): a build that doesn't read this
/// go.work (`GOWORK=off`) stays patched. Returns whether a
/// file changed. Errors (without writing) if the file is absent, or if a
/// *user-authored*
/// `replace` already pins the same `module`+`version` (a duplicate would
/// make the file invalid), or if the `go.work` in effect would override,
/// ignore or reject the replace
/// ([`go_consumer_sync::replace_refusal`](crate::vendor::go_consumer_sync::replace_refusal):
/// the build would link something other than the patched copy).
pub async fn ensure_replace_entry(
    project_root: &Path,
    module: &str,
    version: &str,
    base_rel: &str,
    dry_run: bool,
) -> Result<bool, String> {
    if let Some(refusal) =
        crate::vendor::go_consumer_sync::replace_refusal(project_root, module, version, base_rel)
            .await
    {
        return Err(refusal);
    }
    let host = crate::vendor::go_workspace::replace_host(project_root, module).await;
    let host_path = project_root.join(host.file_name());
    if !dry_run {
        let content = read_regular_to_string(&host_path)
            .await
            .map_err(|e| e.to_string())?;
        upsert_replace_entry(&content, module, version, base_rel)?;
        super::go_sum_backup::save(project_root, base_rel, module, version).await?;
    }
    let upsert = plan_edit(&host_path, |c| {
        upsert_replace_entry(c, module, version, base_rel)
    })
    .await?;
    let go_mod = go_mod_path(project_root);
    let mirrored = if host.mirrors_root_go_mod(go_mod.is_file()) {
        plan_edit(&go_mod, |c| {
            upsert_replace_entry(c, module, version, base_rel)
        })
        .await?
    } else {
        None
    };
    let changed = upsert.is_some() || mirrored.is_some();
    if !dry_run {
        if let Some(new) = mirrored {
            write_go_file(&go_mod, &new).await?;
        }
        if let Some(new) = upsert {
            write_go_file(&host_path, &new).await?;
        }
    }
    Ok(changed)
}

/// Each file [`ensure_replace_entry`] writes the replace of `module` into
/// (the replace host, then the root `go.mod` it mirrors into, see
/// [`ReplaceHost::mirrors_root_go_mod`]) with the socket-owned replace of
/// `module` it holds now, which the write rewrites.
pub async fn superseded_replace(
    project_root: &Path,
    module: &str,
) -> Vec<(ReplaceHost, Option<ReplaceEntry>)> {
    let host = crate::vendor::go_workspace::replace_host(project_root, module).await;
    let mut files = vec![host];
    if host.mirrors_root_go_mod(go_mod_path(project_root).is_file()) {
        files.push(ReplaceHost::GoMod);
    }
    let mut out = Vec::new();
    for file in files {
        let prior = read_regular_to_string(&project_root.join(file.file_name()))
            .await
            .map(|c| parse_replace_entries(&c))
            .unwrap_or_default()
            .into_iter()
            .find(|e| e.module == module && e.socket_owned());
        out.push((file, prior));
    }
    out
}

/// Remove the `replace` directive(s) of one patch record of `module` from
/// `go.mod` and the `go.work` at the project root (pruning an emptied
/// `replace ( … )` block): those `owner` holds for `version`, and any
/// socket-owned one that points into `dir`, the project-relative directory
/// the undo is about to remove (the record's copy, or a vendored patch's
/// uuid dir).
///
/// Go keys a `replace` by module and version, as a patch record is, but a
/// module has at most one socket-owned `replace`. When the manifest holds a
/// second record of the module (the version a bump moved off), the
/// directive is keyed at the other version and points at the other copy:
/// it is the other record's and stays. A user-authored entry, the other
/// owner's entry for the version, or an absent entry is a no-op. Returns
/// the directives it took (would take, on a dry run).
pub async fn drop_record_replace(
    project_root: &Path,
    module: &str,
    version: &str,
    owner: ReplaceOwner,
    dir: &str,
    dry_run: bool,
) -> Result<Vec<ReplaceEntry>, String> {
    let taken = Taken::Record {
        owner,
        version,
        dir,
    };
    drop_taken(project_root, module, taken, dry_run)
        .await
        .map(|(entries, _)| entries)
}

/// Remove the socket-owned `replace` directive(s) of `module` whose target
/// lies in `dir`, the project-relative directory its caller is removing,
/// from `go.mod` and the `go.work` at the project root: the ones that would
/// dangle. A user-authored entry, a directive that points elsewhere, or an
/// absent entry is a no-op. Returns whether a file changed.
pub async fn drop_replace_entry(
    project_root: &Path,
    module: &str,
    dir: &str,
    dry_run: bool,
) -> Result<bool, String> {
    drop_taken(project_root, module, Taken::Into(dir), dry_run)
        .await
        .map(|(_, changed)| changed)
}

/// Restore the saved go.sum lines of the directives `taken` selects, then
/// remove those directives. Returns them, and whether a file changed.
async fn drop_taken(
    project_root: &Path,
    module: &str,
    taken: Taken<'_>,
    dry_run: bool,
) -> Result<(Vec<ReplaceEntry>, bool), String> {
    let entries: Vec<_> = read_replace_entries(project_root)
        .await
        .into_iter()
        .filter(|entry| taken.takes(module, entry))
        .collect();
    // A dry run makes the same checks (a conflicting or invalid saved
    // checksum refuses) without writing go.sum, so it predicts the run.
    let sums = if entries.is_empty() {
        None
    } else {
        super::go_sum_backup::restore(project_root, &entries).await?
    };
    // go.sum changes only once the directive is gone, so a failed edit
    // leaves both as they were.
    let changed = remove_from_replace_files(project_root, module, taken, dry_run).await?;
    if let (Some(sums), false) = (sums, dry_run) {
        super::go_sum_backup::write(project_root, &sums).await?;
    }
    Ok((entries, changed))
}

/// Remove the directives of `module` that `taken` selects from the root
/// `go.work` (when present) and the root `go.mod`, leaving go.sum alone.
/// Returns whether a file changed.
async fn remove_from_replace_files(
    project_root: &Path,
    module: &str,
    taken: Taken<'_>,
    dry_run: bool,
) -> Result<bool, String> {
    let work = project_root.join("go.work");
    let go_mod = go_mod_path(project_root);
    let has_work = work.is_file();
    let mut changed = false;
    if has_work {
        changed |= edit_file(&work, dry_run, |c| remove_taken(c, module, taken)).await?;
    }
    // A go.work root has no go.mod of its own; without go.work one is
    // required, so its absence is the error.
    if !has_work || go_mod.exists() {
        changed |= edit_file(&go_mod, dry_run, |c| remove_taken(c, module, taken)).await?;
    }
    Ok(changed)
}

/// Drop the directives `taken` selects for the cleanup of a failed apply
/// that has removed, or is about to remove, the copy they redirect to: a
/// directive must not survive a refused go.sum restore (a conflicting or
/// unreadable saved checksum), or every `go build` fails on the missing
/// replacement directory. The restore is attempted first; when it refuses,
/// the directive is still dropped and go.sum (and the saved lines) are left
/// as they were. Returns whether the saved lines were restored.
pub(crate) async fn drop_replace_entry_for_cleanup(
    project_root: &Path,
    module: &str,
    taken: Taken<'_>,
) -> Result<bool, String> {
    if drop_taken(project_root, module, taken, false).await.is_ok() {
        return Ok(true);
    }
    remove_from_replace_files(project_root, module, taken, false)
        .await
        .map(|_| false)
}

// ── file resolution + read/write ──────────────────────────────────────────────

fn go_mod_path(project_root: &Path) -> PathBuf {
    project_root.join("go.mod")
}

/// Apply a pure transform to `go.mod` (or `go.work`), writing only if it
/// changed and `!dry_run`. Unlike `.cargo/config.toml`, the file is
/// **required** to exist (it defines the module or workspace): a missing
/// file is an error, not an empty start.
async fn edit_file(
    path: &Path,
    dry_run: bool,
    transform: impl FnOnce(&str) -> Result<Option<String>, String>,
) -> Result<bool, String> {
    match plan_edit(path, transform).await? {
        None => Ok(false),
        Some(new) => {
            if !dry_run {
                write_go_file(path, &new).await?;
            }
            Ok(true)
        }
    }
}

/// [`edit_file`]'s read and transform: the new content, or `None` when it
/// is unchanged. A change to a symlinked file is refused: the atomic
/// rename would replace the link with a regular file.
async fn plan_edit(
    path: &Path,
    transform: impl FnOnce(&str) -> Result<Option<String>, String>,
) -> Result<Option<String>, String> {
    let content = read_regular_to_string(path)
        .await
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let new = transform(&content)?;
    if new.is_some() {
        if let Some(refusal) = symlink_refusal(path).await {
            return Err(refusal);
        }
    }
    Ok(new)
}

/// Why `path` cannot be rewritten in place: it is a symbolic link.
pub(crate) async fn symlink_refusal(path: &Path) -> Option<String> {
    let linked = tokio::fs::symlink_metadata(path)
        .await
        .is_ok_and(|m| m.file_type().is_symlink());
    let name = path.file_name()?.to_string_lossy();
    linked.then(|| crate::hosted::engine::symlink_refusal(&name).message)
}

async fn write_go_file(path: &Path, new: &str) -> Result<(), String> {
    // go.mod is user-owned (their own require/replace directives and
    // comments live alongside our socket `replace`) — a torn write
    // would corrupt a manifest that no longer builds, and the swap
    // must keep the file's permission bits.
    crate::utils::fs::atomic_write_bytes_preserving_mode(path, new.as_bytes())
        .await
        .map_err(|e| format!("write {}: {e}", path.display()))
}

// ── pure reader ────────────────────────────────────────────────────────────
// The directive parsers the writers and lockfile discovery
// (`vex::discover::golang`) share, plus discovery's strict read-side checks.

/// Strip a trailing `// …` line comment. Module paths and our `./…` targets
/// never contain `//`, so the first occurrence is the comment. Lockfile
/// discovery (`vex::discover::golang`) reads go.mod / go.work with the same
/// rule.
pub(crate) fn strip_comment(line: &str) -> &str {
    match line.find("//") {
        Some(idx) => &line[..idx],
        None => line,
    }
}

/// Walk every directive body for `keyword` — the single-line form
/// (`keyword <body>`) and the members of a `keyword ( … )` block — calling
/// `f(line_index, body)` with the comment stripped and whitespace trimmed.
fn for_each_directive_body(
    content: &str,
    keyword: &str,
    mut f: impl FnMut(usize, &str) -> Result<(), String>,
) -> Result<(), String> {
    let mut in_block = false;
    for (i, raw) in content.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(body) = directive_body(line, keyword, &mut in_block) {
            f(i, body)?;
        }
    }
    Ok(())
}

/// A go.mod token with its quotes removed: the lexer accepts `"…"` and
/// `` `…` `` strings anywhere a module path or version may appear.
fn unquote(tok: &str) -> &str {
    for q in ['"', '`'] {
        if let Some(inner) = tok.strip_prefix(q).and_then(|t| t.strip_suffix(q)) {
            return inner;
        }
    }
    tok
}

/// One step of [`for_each_directive_body`]'s walk for `keyword` over an
/// already comment-stripped, trimmed, non-empty `line`: the directive body
/// the walk hands its callback, if any, updating the block state.
fn directive_body<'l>(line: &'l str, keyword: &str, in_block: &mut bool) -> Option<&'l str> {
    if *in_block {
        if line == ")" {
            *in_block = false;
            None
        } else {
            Some(line)
        }
    } else if let Some(after) = line.strip_prefix(keyword) {
        let rest = after.trim_start();
        match rest {
            "(" => {
                *in_block = true;
                None
            }
            "()" => None, // empty inline block — nothing inside
            // Go's lexer separates tokens on ANY whitespace, so
            // `replace\tmod …` is as valid as `replace mod …` (and
            // `replaceX` is a different word entirely).
            _ => (after.starts_with(char::is_whitespace) && !rest.is_empty()).then_some(rest),
        }
    } else {
        None
    }
}

/// True if a replacement RHS token is a filesystem path (vs a module path).
/// Go's rule: a path begins with `./`, `../`, `/`, or a Windows drive/`\`.
fn rhs_is_path(tok: &str) -> bool {
    tok.starts_with("./")
        || tok.starts_with("../")
        || tok.starts_with('/')
        || tok.starts_with(".\\")
        || tok.starts_with("..\\")
        || (tok.len() >= 2 && tok.as_bytes()[1] == b':') // C:\…
}

/// Parse the `module path => target [version]` body of a replace directive
/// (the part after the `replace` keyword, or a line inside a `replace ( … )`
/// block). Returns `None` if there is no `=>` (not a replace body).
pub(crate) fn parse_replace_body(body: &str) -> Option<ReplaceEntry> {
    let (lhs, rhs) = body.split_once("=>")?;
    let lhs: Vec<&str> = lhs.split_whitespace().map(unquote).collect();
    let rhs: Vec<&str> = rhs.split_whitespace().map(unquote).collect();
    let module = (*lhs.first()?).to_string();
    let version = lhs.get(1).map(|s| s.to_string());
    let first_rhs = rhs.first()?;
    let (path, rhs_module, rhs_version, owner) = if rhs_is_path(first_rhs) {
        let p = (*first_rhs).to_string();
        let owner = detect_owner(&p);
        (Some(p), None, None, owner)
    } else {
        // Module-to-module replacement: socket-owned iff the RHS module lives
        // in the hosted namespace (the sole ownership signal — see module doc).
        let m = (*first_rhs).to_string();
        let owner = is_hosted_module_path(&m).then_some(ReplaceOwner::Hosted);
        (None, Some(m), rhs.get(1).map(|s| s.to_string()), owner)
    };
    Some(ReplaceEntry {
        module,
        version,
        path,
        rhs_module,
        rhs_version,
        owner,
    })
}

/// Parse every `replace` directive (single-line and block forms). Pure —
/// exposed so the hosted rewriter (which works on in-memory content, not the
/// disk) can inspect the state it produced.
pub fn parse_replace_entries(content: &str) -> Vec<ReplaceEntry> {
    let mut out = Vec::new();
    let _ = for_each_directive_body(content, "replace", |_, body| {
        out.extend(parse_replace_body(body));
        Ok(())
    });
    out
}

/// Parse a `go.work` file's `use` directives into the member directories
/// they name (as written, unquoted), single-line and block form alike.
pub fn parse_use_dirs(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let _ = for_each_directive_body(content, "use", |_, body| {
        if let Some(tok) = body.split_whitespace().next() {
            out.push(unquote(tok).to_string());
        }
        Ok(())
    });
    out
}

/// Parse `require` directives into `module -> version` (last wins; the module
/// graph selects one version per module path). Pure — exposed for the hosted
/// rewriter's stale-pin cross-check (a version-pinned `replace` is silently
/// inert when the graph resolves a different version).
pub fn parse_required_versions(content: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let _ = for_each_directive_body(content, "require", |_, body| {
        let mut toks = body.split_whitespace().map(unquote);
        if let (Some(m), Some(v)) = (toks.next(), toks.next()) {
            out.insert(m.to_string(), v.to_string());
        }
        Ok(())
    });
    out
}

/// True when the `go` directive is 1.17 or later, so the module graph is
/// pruned and `require` lists the selected version of every module that
/// provides a package to the build. Without the directive go assumes 1.16,
/// whose `require` set is only a set of lower bounds.
pub fn prunes_module_graph(content: &str) -> bool {
    matches!(go_directive_version(content), Some(GoDirective { major, minor, .. }) if major > 1 || major == 1 && minor >= 17)
}

/// The version a go.mod / go.work `go` directive declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GoDirective {
    pub major: u32,
    pub minor: u32,
    /// False for a prerelease of `minor` (`1.22rc1`, `1.21beta1`), which Go
    /// orders below the release it precedes (`1.22rc1 < 1.22`).
    pub release: bool,
}

/// The last `go` directive in `content`, parsed as [`GoDirective`]: the
/// minor version's leading digits, so `1.22rc1` reads as a 1.22 prerelease.
/// `None` without a directive or with an unparseable version.
pub(crate) fn go_directive_version(content: &str) -> Option<GoDirective> {
    let mut found = None;
    let _ = for_each_directive_body(content, "go", |_, body| {
        let version = body.split_whitespace().next().unwrap_or("");
        let mut parts = version.splitn(2, '.');
        found = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .and_then(|major| {
                let rest = parts.next().unwrap_or("0");
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                let minor = digits.parse::<u32>().ok()?;
                let suffix = &rest[digits.len()..];
                Some(GoDirective {
                    major,
                    minor,
                    release: suffix.is_empty() || suffix.starts_with('.'),
                })
            });
        Ok(())
    });
    found
}

/// The module path the go.mod `module` directive declares, in its
/// single-line (`module example.com/m`) or block (`module ( … )`) form,
/// quoted or bare, with a trailing `//` comment and a leading BOM allowed.
/// `None` when the directive is missing, takes other than exactly one
/// token (`module foo bar`), or names an empty, still-quoted (`module ""`)
/// or unsafe path.
pub fn module_path(text: &str) -> Option<String> {
    let text = normalize_for_read(text);
    let mut first = None;
    let _ = for_each_directive_body(&text, "module", |_, body| {
        first.get_or_insert_with(|| body.to_string());
        Ok(())
    });
    let body = first?;
    let mut toks = body.split_whitespace();
    let module = toks.next()?;
    let plausible = toks.next().is_none()
        && !module.contains(['"', '`'])
        && crate::patch::path_safety::is_safe_multi_segment(module);
    plausible.then(|| module.to_string())
}

/// A go.mod-grammar file (go.mod / go.work) as the go command tokenizes it,
/// for the read-only parsers: a leading UTF-8 BOM dropped and every Go
/// string literal whose contents need no unescaping (no `\`, no whitespace
/// — `"github.com/foo/bar"`, `` `v1.2.3` ``) replaced with its bare token.
/// Anything else is left verbatim (and so never parses as ours). Writers
/// edit the raw text instead.
pub(crate) fn normalize_for_read(text: &str) -> String {
    unquote_tokens(crate::formats::text::strip_bom(text))
}

fn unquote_tokens(text: &str) -> String {
    text.split_inclusive('\n').map(unquote_line).collect()
}

fn unquote_line(line: &str) -> Cow<'_, str> {
    let is_quote = |c: char| c == '"' || c == '`';
    if !line.contains(is_quote) {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find(is_quote) {
        // A quote inside a trailing comment stays as it is.
        if rest[..i].contains("//") {
            break;
        }
        let quote = rest[i..].chars().next().unwrap_or('"');
        let body = &rest[i + 1..];
        let Some(j) = body.find(quote) else {
            break;
        };
        let inner = &body[..j];
        if inner.is_empty() || inner.contains(|c: char| c == '\\' || c.is_whitespace()) {
            break;
        }
        out.push_str(&rest[..i]);
        out.push_str(inner);
        rest = &body[j + 1..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Why go would reject the file's `( … )` block structure, if it would: a
/// block opened inside another, a stray `)`, or a block never closed make
/// the whole file unparseable to go. Strict on purpose — the writers keep
/// [`for_each_directive_body`]'s tolerant walk so they can still edit (and
/// repair) such a file.
pub(crate) fn block_structure_error(text: &str) -> Option<String> {
    let mut open: Option<usize> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let opens = line
            .strip_suffix('(')
            .map(str::trim_end)
            .is_some_and(|kw| !kw.is_empty() && !kw.contains(char::is_whitespace));
        match (open, line == ")", opens) {
            (Some(start), _, true) => {
                return Some(format!(
                    "line {}: block opened inside the block of line {}",
                    i + 1,
                    start + 1
                ))
            }
            (Some(_), true, _) => open = None,
            (None, true, _) => return Some(format!("line {}: `)` outside a block", i + 1)),
            (None, false, true) => open = Some(i),
            _ => {}
        }
    }
    open.map(|start| format!("line {}: block is never closed", start + 1))
}

/// The patch uuid of a Socket hosted module path, strictly as the hosted
/// rewriter writes it: [`HOSTED_GO_MODULE_PREFIX`]`<uuid>` or `…/<uuid>/v<N>`
/// (`N >= 2`). Any other shape under the prefix (a grant-token segment, an
/// uppercase uuid, a placeholder) is `None`.
pub(crate) fn hosted_module_uuid(module: &str) -> Option<String> {
    let rest = module.strip_prefix(HOSTED_GO_MODULE_PREFIX)?;
    let (uuid, suffix) = match rest.split_once('/') {
        Some((uuid, suffix)) => (uuid, Some(suffix)),
        None => (rest, None),
    };
    let suffix_ok = suffix.is_none_or(|s| {
        s.strip_prefix('v').is_some_and(|n| {
            !n.is_empty()
                && !n.starts_with('0')
                && n.bytes().all(|b| b.is_ascii_digit())
                && n != "1"
        })
    });
    (suffix_ok && is_canonical_uuid(uuid)).then(|| uuid.to_string())
}

// ── pure transforms ──────────────────────────────────────────────────────────

/// Upsert a socket-owned `replace module version => ./<base_rel>/…@version`.
fn upsert_replace_entry(
    content: &str,
    module: &str,
    version: &str,
    base_rel: &str,
) -> Result<Option<String>, String> {
    upsert_socket_replace(
        content,
        module,
        version,
        &replace_target_path(base_rel, module, version),
    )
}

/// Upsert a socket-owned module-to-module
/// `replace module version => rhs_module rhs_version` (the hosted redirect
/// shape — `rhs_module` must live under [`HOSTED_GO_MODULE_PREFIX`] or the
/// written directive would not parse back as socket-owned). Pure: callers
/// (the hosted rewriter) operate on in-memory file content, not the disk.
pub fn upsert_hosted_replace_entry(
    content: &str,
    module: &str,
    version: &str,
    rhs_module: &str,
    rhs_version: &str,
) -> Result<Option<String>, String> {
    debug_assert!(is_hosted_module_path(rhs_module));
    upsert_socket_replace(
        content,
        module,
        version,
        &format!("{rhs_module} {rhs_version}"),
    )
}

/// Shared upsert core: `target` is the full right-hand side — either a
/// `./`-prefixed filesystem path or `"<module> <version>"`.
fn upsert_socket_replace(
    content: &str,
    module: &str,
    version: &str,
    target: &str,
) -> Result<Option<String>, String> {
    // Locate the existing socket-owned replace lines for `module`, and detect
    // a conflicting user-authored replace pinning the same module+version.
    let mut socket_lines: Vec<usize> = Vec::new();
    for_each_directive_body(content, "replace", |i, body| {
        inspect_existing(body, module, version, target, i, &mut socket_lines)
    })?;
    let mut out = content.to_string();
    Ok(apply_socket_replace(&mut out, &socket_lines, module, version, target).then_some(out))
}

/// The write half of [`upsert_socket_replace`], in place: refresh the first
/// socket-owned directive in `socket_lines` (dropping the rest), or append
/// one. Returns whether `content` changed.
fn apply_socket_replace(
    content: &mut String,
    socket_lines: &[usize],
    module: &str,
    version: &str,
    target: &str,
) -> bool {
    let want_line = format!("replace {module} {version} => {target}");

    if let Some((&idx, duplicates)) = socket_lines.split_first() {
        // Rewrite the first socket-owned line in place, preserving whether it
        // was a block member (`\tmodule … => …`) or a single-line `replace …`
        // and any trailing `// comment`.
        let mut lines: Vec<Option<String>> = content.lines().map(|l| Some(l.to_string())).collect();
        let raw = lines[idx].as_deref().unwrap_or_default();
        let indent: String = raw.chars().take_while(|c| c.is_whitespace()).collect();
        let is_block_member = !strip_comment(raw)
            .trim_start()
            .strip_prefix("replace")
            .is_some_and(|rest| rest.starts_with(char::is_whitespace));
        let mut new = if is_block_member {
            format!("{indent}{module} {version} => {target}")
        } else {
            format!("{indent}{want_line}")
        };
        if let Some(comment) = raw.find("//").map(|i| &raw[i..]) {
            new = format!("{new} {comment}");
        }
        let changed = lines[idx].as_deref() != Some(new.as_str()) || !duplicates.is_empty();
        lines[idx] = Some(new);
        // Any further socket-owned line for the module (a merge that kept
        // both a vendored and a hosted directive) would duplicate the one
        // just written — go rejects that go.mod — so drop it, with the blank
        // separator the upsert put in front of a single-line directive.
        for &dup in duplicates {
            lines[dup] = None;
            let next_blank = lines
                .get(dup + 1)
                .is_none_or(|l| l.as_deref().is_some_and(|l| l.trim().is_empty()));
            if dup > 0
                && next_blank
                && lines[dup - 1]
                    .as_deref()
                    .is_some_and(|l| l.trim().is_empty())
            {
                lines[dup - 1] = None;
            }
        }
        if !changed {
            return false;
        }
        let kept: Vec<String> = lines.into_iter().flatten().collect();
        *content = join_preserving_trailing_newline(&kept, content);
        return true;
    }

    // No socket-owned entry yet → append a single-line directive, separated
    // from the previous stanza by one blank line (the shape `go mod tidy`
    // itself produces — anything else makes the first day-2 tidy churn the
    // committed go.mod). New lines use the file's own terminator so a CRLF
    // go.mod round-trips byte-identical through ensure→drop, and a file
    // without a final newline stays without one so removal can restore it.
    let eol = crate::utils::line_endings::terminator(content);
    let body = content;
    let final_newline = body.is_empty() || body.ends_with('\n');
    if !body.is_empty() && !body.ends_with('\n') {
        body.push_str(eol);
    }
    // A trailing blank line counts whichever break spells it: on a mixed
    // file the blank may be `\r\n` while `eol` is the majority `\n`.
    let ends_blank = body
        .strip_suffix('\n')
        .map(|rest| rest.strip_suffix('\r').unwrap_or(rest))
        .is_some_and(|rest| rest.ends_with('\n'));
    if !body.is_empty() && !ends_blank {
        body.push_str(eol);
    }
    body.push_str(&want_line);
    if final_newline {
        body.push_str(eol);
    }
    true
}

/// Everything the hosted rewriter reads from `go.mod` for one dep, gathered
/// in ONE walk instead of three (`parse_replace_entries`,
/// `parse_required_versions`, and [`upsert_hosted_replace_entry`]'s own scan).
pub(crate) struct HostedReplaceScan {
    /// The first socket-owned `replace` for the module — exactly
    /// `parse_replace_entries(content).find(module && socket_owned)`.
    pub(crate) prior: Option<ReplaceEntry>,
    /// `parse_required_versions(content).get(module)` (last wins).
    pub(crate) required: Option<String>,
    /// The socket-owned lines [`upsert_hosted_replace_entry`] would refresh
    /// (the first) and drop (the rest), or the conflict it would refuse with.
    upsert: Result<Vec<usize>, String>,
}

/// Scan `content` for [`HostedReplaceScan`]: the `replace` and `require`
/// walks of [`for_each_directive_body`] run side by side over the same lines,
/// each with its own block state, exactly as the separate walks would.
pub(crate) fn scan_hosted_replace(
    content: &str,
    module: &str,
    version: &str,
    rhs_module: &str,
    rhs_version: &str,
) -> HostedReplaceScan {
    let target = format!("{rhs_module} {rhs_version}");
    let mut prior: Option<(usize, ReplaceEntry)> = None;
    let mut required: Option<String> = None;
    let mut socket_lines: Vec<usize> = Vec::new();
    let mut conflict: Option<String> = None;
    let mut in_replace = false;
    let mut in_require = false;
    for (i, raw) in content.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(body) = directive_body(line, "replace", &mut in_replace) {
            if conflict.is_none() {
                if let Err(e) =
                    inspect_existing(body, module, version, &target, i, &mut socket_lines)
                {
                    conflict = Some(e);
                }
            }
            if prior.is_none() {
                if let Some(e) = parse_replace_body(body) {
                    if e.module == module && e.socket_owned() {
                        prior = Some((i, e));
                    }
                }
            }
        }
        if let Some(body) = directive_body(line, "require", &mut in_require) {
            let mut toks = body.split_whitespace().map(unquote);
            if let (Some(m), Some(v)) = (toks.next(), toks.next()) {
                if m == module {
                    required = Some(v.to_string());
                }
            }
        }
    }
    let upsert = match conflict {
        Some(e) => Err(e),
        None => Ok(socket_lines),
    };
    HostedReplaceScan {
        prior: prior.map(|(_, e)| e),
        required,
        upsert,
    }
}

/// [`upsert_hosted_replace_entry`] from a [`scan_hosted_replace`] of the
/// same `content`, editing it in place (an append does not copy the
/// file). `Ok(true)` when it changed.
pub(crate) fn apply_hosted_replace(
    content: &mut String,
    scan: &HostedReplaceScan,
    module: &str,
    version: &str,
    rhs_module: &str,
    rhs_version: &str,
) -> Result<bool, String> {
    debug_assert!(is_hosted_module_path(rhs_module));
    let socket_lines = scan.upsert.as_deref().map_err(Clone::clone)?;
    Ok(apply_socket_replace(
        content,
        socket_lines,
        module,
        version,
        &format!("{rhs_module} {rhs_version}"),
    ))
}

/// Inspect an existing replace `body` (after `replace `, or a block line) for
/// the target `module`: record a socket-owned match (to refresh) or reject a
/// user-authored same-version pin (a duplicate would be invalid go.mod).
fn inspect_existing(
    body: &str,
    module: &str,
    version: &str,
    want_target: &str,
    line_idx: usize,
    socket_lines: &mut Vec<usize>,
) -> Result<(), String> {
    let Some(e) = parse_replace_body(body) else {
        return Ok(());
    };
    if e.module != module {
        return Ok(());
    }
    if e.socket_owned() {
        // A socket-owned entry (any version, ANY owner): refresh it in
        // place. The cross-owner rewrite is the takeover mechanism — a single
        // atomic go.mod write repoints e.g. a go-patches redirect at the
        // vendor copy (or a hosted module) with no remove+add window.
        socket_lines.push(line_idx);
        return Ok(());
    }
    // A user-authored replace for the same module. Only the *same version*
    // (or a version-less catch-all) collides with the directive we want to add.
    let same_version = e.version.as_deref() == Some(version) || e.version.is_none();
    let existing_target = e.path.clone().or_else(|| {
        e.rhs_module.as_ref().map(|m| match &e.rhs_version {
            Some(v) => format!("{m} {v}"),
            None => m.clone(),
        })
    });
    if same_version && existing_target.as_deref() != Some(want_target) {
        return Err(format!(
            "go.mod already has a user-authored `replace {module}{}` => {}; \
             refusing to overwrite",
            e.version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default(),
            existing_target.as_deref().unwrap_or("<module>")
        ));
    }
    Ok(())
}

/// Remove `owner`'s `replace` directive(s) for `module`, pruning an emptied
/// `replace ( … )` block. The other owners' directives are left untouched.
/// Pure — exposed so the hosted rewriter can reconcile away its own stale
/// (require-version-mismatched, silently inert) directive.
pub fn remove_replace_entry(
    content: &str,
    module: &str,
    owner: ReplaceOwner,
) -> Result<Option<String>, String> {
    remove_taken(content, module, Taken::Owned(owner))
}

/// Remove the `replace` directive(s) of `module` that `taken` selects,
/// pruning an emptied `replace ( … )` block. Pure.
fn remove_taken(content: &str, module: &str, taken: Taken<'_>) -> Result<Option<String>, String> {
    let lines: Vec<&str> = content.lines().collect();
    let mut keep = vec![true; lines.len()];

    // Track block extents so we can prune a block that becomes empty.
    let mut i = 0;
    let mut changed = false;
    while i < lines.len() {
        let line = strip_comment(lines[i]).trim();
        if line.strip_prefix("replace").map(str::trim_start) == Some("(") {
            // Block spans [i, close]; mark socket-owned members for removal.
            let open = i;
            let mut close = i;
            let mut members_total = 0usize;
            let mut members_removed = 0usize;
            let mut j = i + 1;
            while j < lines.len() {
                let inner = strip_comment(lines[j]).trim();
                if inner == ")" {
                    close = j;
                    break;
                }
                if !inner.is_empty() {
                    members_total += 1;
                    if let Some(e) = parse_replace_body(inner) {
                        if taken.takes(module, &e) {
                            keep[j] = false;
                            members_removed += 1;
                            changed = true;
                        }
                    }
                }
                close = j;
                j += 1;
            }
            // If every member was removed, drop the whole block (open + close).
            if members_total > 0 && members_removed == members_total {
                keep[open] = false;
                if close < lines.len() {
                    keep[close] = false;
                }
            }
            i = close + 1;
            continue;
        }
        if let Some(after) = line.strip_prefix("replace") {
            if after.starts_with(char::is_whitespace) {
                if let Some(e) = parse_replace_body(after) {
                    if taken.takes(module, &e) {
                        keep[i] = false;
                        changed = true;
                        // The upsert appends its single-line directive behind
                        // ONE blank separator (the gofmt stanza shape `go mod
                        // tidy` itself produces). Removal must be its exact
                        // inverse or a vendor/apply→revert round-trip strands
                        // a blank line and the restored go.mod is no longer
                        // byte-identical. Drop the preceding blank only when
                        // it isn't doing separation work for what FOLLOWS
                        // (next line is EOF or itself blank) — a blank
                        // between the directive and real user content below
                        // stays.
                        if i > 0
                            && lines[i - 1].trim().is_empty()
                            && (i + 1 >= lines.len() || lines[i + 1].trim().is_empty())
                        {
                            keep[i - 1] = false;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    if !changed {
        return Ok(None);
    }

    let kept: Vec<String> = lines
        .iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(l, _)| l.to_string())
        .collect();
    Ok(Some(join_preserving_trailing_newline(&kept, content)))
}

/// Re-join lines with the file's dominant terminator (`str::lines` strips the
/// `\r`, so joining with bare `\n` would LF-normalize every untouched line of
/// a CRLF go.mod), restoring a trailing newline iff the original had one.
fn join_preserving_trailing_newline(lines: &[String], original: &str) -> String {
    let eol = crate::utils::line_endings::terminator(original);
    let mut out = lines.join(eol);
    if original.ends_with('\n') {
        out.push_str(eol);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::fs;

    /// The go-patches copy the directive of `example.com/m` v1.0.0 points at.
    const M_COPY: &str = ".socket/go-patches/example.com/m@v1.0.0";

    /// The read-only go.mod parsers drop exactly one leading BOM
    /// (`formats::text::strip_bom`); a second one stays content.
    #[test]
    fn normalize_for_read_drops_one_leading_bom_only() {
        assert_eq!(normalize_for_read("module \"a/b\"\n"), "module a/b\n");
        assert_eq!(
            normalize_for_read("\u{feff}module \"a/b\"\n"),
            "module a/b\n"
        );
        assert_eq!(
            normalize_for_read("\u{feff}\u{feff}module a/b\n"),
            "\u{feff}module a/b\n"
        );
    }

    // ── path ownership ───────────────────────────────────────────────
    #[test]
    fn test_detect_owner() {
        use ReplaceOwner::*;
        assert_eq!(
            detect_owner("./.socket/go-patches/github.com/x/y@v1.0.0"),
            Some(GoPatches)
        );
        assert_eq!(detect_owner(".socket/go-patches/x@v1.0.0"), Some(GoPatches));
        assert_eq!(detect_owner("sub/.socket/go-patches/x@v1.0.0"), None);
        assert_eq!(
            detect_owner("./.socket/vendor/golang/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/github.com/x/y@v1.0.0"),
            Some(Vendor)
        );
        assert_eq!(
            detect_owner(".socket/vendor/golang/u/x@v1.0.0"),
            Some(Vendor)
        );
        assert_eq!(detect_owner("../fork"), None);
        assert_eq!(detect_owner("./vendor/x"), None);
        assert_eq!(detect_owner("/abs/.socketX/go-patches/x"), None);
        // The npm/composer vendor dirs are NOT golang-owned replace targets.
        assert_eq!(detect_owner(".socket/vendor/npm/u/x.tgz"), None);
    }

    #[test]
    fn test_rhs_is_path() {
        assert!(rhs_is_path("./local"));
        assert!(rhs_is_path("../local"));
        assert!(rhs_is_path("/abs"));
        assert!(!rhs_is_path("example.com/mod"));
        assert!(!rhs_is_path("github.com/x/y"));
    }

    #[test]
    fn test_replace_target_path() {
        assert_eq!(
            replace_target_path(GO_PATCHES_DIR, "github.com/foo/bar", "v1.4.2"),
            "./.socket/go-patches/github.com/foo/bar@v1.4.2"
        );
    }

    #[test]
    fn unquote_only_touches_plain_literals() {
        assert_eq!(
            super::unquote_tokens("replace \"a/b\" v1 => `c` v2\n"),
            "replace a/b v1 => c v2\n"
        );
        assert_eq!(super::unquote_tokens("x \"a b\" y\n"), "x \"a b\" y\n");
        assert_eq!(super::unquote_tokens("x \"a\\tb\" y\n"), "x \"a\\tb\" y\n");
        assert_eq!(super::unquote_tokens("x // \"c\"\n"), "x // \"c\"\n");
        assert_eq!(
            super::unquote_tokens("x \"unterminated\n"),
            "x \"unterminated\n"
        );
    }

    // ── parse ────────────────────────────────────────────────────────
    #[test]
    fn module_path_reads_every_directive_form() {
        let m = |t: &str| module_path(t);
        let gin = Some("github.com/gin-gonic/gin".to_string());
        assert_eq!(m("module github.com/gin-gonic/gin\n\ngo 1.21\n"), gin);
        assert_eq!(m("module \"github.com/gin-gonic/gin\"\n"), gin);
        assert_eq!(m("module `github.com/gin-gonic/gin`\n"), gin);
        assert_eq!(m("module\tgithub.com/gin-gonic/gin\n"), gin);
        assert_eq!(m("module github.com/gin-gonic/gin // note\n"), gin);
        assert_eq!(m("module github.com/gin-gonic/gin   \n"), gin);
        assert_eq!(m("\u{feff}module github.com/gin-gonic/gin\r\n"), gin);
        assert_eq!(m("// header\n\nmodule github.com/gin-gonic/gin\n"), gin);
        assert_eq!(
            m("module (\n\tgithub.com/gin-gonic/gin\n)\n\ngo 1.21\n"),
            gin
        );
        assert_eq!(m("module (\n\t\"github.com/gin-gonic/gin\" // c\n)\n"), gin);
    }

    #[test]
    fn module_path_rejects_malformed_directives() {
        for text in [
            "",
            "go 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
            "module\n",
            "module \"\"\n\ngo 1.21\n",
            "  module \"\"  \n",
            "module \"foo bar\"\n",
            "module github.com/foo/bar extra junk\n",
            "modulepath github.com/should/not/match\n",
            "modulepath = x\n",
            "module ()\n",
            "module (\n)\n",
            "module ../x\n",
            "module /abs/path\n",
            "module C:/x\n",
        ] {
            assert_eq!(module_path(text), None, "{text:?}");
        }
    }

    #[test]
    fn test_parse_single_and_block() {
        let gomod = "\
module example.com/app

go 1.21

require (
\tgithub.com/foo/bar v1.4.2
\texample.com/baz v2.0.0 // indirect
)

replace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2

replace (
\texample.com/baz v2.0.0 => ../local-baz
\texample.com/qux => example.com/qux-fork v1.1.0
)
";
        let entries = parse_replace_entries(gomod);
        assert_eq!(entries.len(), 3);
        let bar = entries
            .iter()
            .find(|e| e.module == "github.com/foo/bar")
            .unwrap();
        assert!(bar.socket_owned());
        assert_eq!(bar.version.as_deref(), Some("v1.4.2"));
        let baz = entries
            .iter()
            .find(|e| e.module == "example.com/baz")
            .unwrap();
        assert!(!baz.socket_owned());
        assert_eq!(baz.path.as_deref(), Some("../local-baz"));
        let qux = entries
            .iter()
            .find(|e| e.module == "example.com/qux")
            .unwrap();
        assert!(!qux.socket_owned());
        assert_eq!(qux.path, None, "module-to-module replacement has no path");

        let req = parse_required_versions(gomod);
        assert_eq!(
            req.get("github.com/foo/bar").map(String::as_str),
            Some("v1.4.2")
        );
        assert_eq!(
            req.get("example.com/baz").map(String::as_str),
            Some("v2.0.0")
        );
    }

    #[test]
    fn test_parse_require_single() {
        let gomod = "module m\n\ngo 1.21\n\nrequire github.com/x/y v1.0.0\n";
        let req = parse_required_versions(gomod);
        assert_eq!(
            req.get("github.com/x/y").map(String::as_str),
            Some("v1.0.0")
        );
    }

    /// `for_each_directive_body` must NOT treat a keyword-PREFIXED word
    /// (`replacements …`), a bare `replace` with no body, or a body without
    /// `=>` as a replace directive: Go's lexer separates tokens on
    /// whitespace, so `replaceX` is a different word entirely, and
    /// `parse_replace_body` tolerates (skips) an arrow-less body instead of
    /// erroring. Parse yields nothing; upsert and remove leave all three
    /// shapes untouched.
    #[test]
    fn test_keyword_prefixed_words_and_arrowless_bodies_are_ignored() {
        let gomod = "module m\n\nreplacements github.com/x/y v1.0.0 => ../fork\nreplace\nreplace github.com/foo/bar-incomplete\n";

        // None of the three lines parses as a replace directive.
        assert!(parse_replace_entries(gomod).is_empty());

        // Upsert skips the arrow-less body (no error, no match) and still
        // appends our directive, keeping every original line verbatim.
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert!(out.contains("replacements github.com/x/y v1.0.0 => ../fork"));
        assert!(out.contains("\nreplace\n"));
        assert!(out.contains("\nreplace github.com/foo/bar-incomplete\n"));
        assert!(out.contains(
            "replace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
        ));

        // Remove must not touch a keyword-prefixed word ("replacements" is
        // not `replace <body>`) nor an arrow-less body.
        assert!(
            remove_replace_entry(gomod, "github.com/x/y", ReplaceOwner::GoPatches)
                .unwrap()
                .is_none()
        );
        assert!(remove_replace_entry(
            gomod,
            "github.com/foo/bar-incomplete",
            ReplaceOwner::GoPatches
        )
        .unwrap()
        .is_none());
    }

    // ── upsert ───────────────────────────────────────────────────────
    #[test]
    fn test_upsert_appends_single_line() {
        let gomod = "module example.com/app\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert!(out.contains(
            "replace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
        ));
        // Original content preserved.
        assert!(out.contains("require github.com/foo/bar v1.4.2"));
        assert!(out.ends_with('\n'));
        // Idempotent.
        assert!(
            upsert_replace_entry(&out, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
                .unwrap()
                .is_none()
        );
    }

    /// Appending to a go.mod whose content does not end with a newline: the
    /// upsert must first terminate the last line, then add the one blank
    /// stanza separator — never glue the directive onto `module m`.
    #[test]
    fn test_upsert_appends_to_newline_less_go_mod() {
        let out = upsert_replace_entry("module m", "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert_eq!(
            out,
            "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
        );
        let restored = remove_replace_entry(&out, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert_eq!(
            restored, "module m",
            "no final newline gained on round-trip"
        );
        // A go.work block without a final newline round-trips too, through
        // a second replace and either removal order.
        let work = "go 1.18\n\nuse (\n\t./a\n\t./b\n)";
        let one = upsert_replace_entry(work, "example.com/x", "v1.0.0", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        let two = upsert_replace_entry(&one, "example.com/y", "v1.0.0", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        for (first, second) in [
            ("example.com/x", "example.com/y"),
            ("example.com/y", "example.com/x"),
        ] {
            let mid = remove_replace_entry(&two, first, ReplaceOwner::GoPatches)
                .unwrap()
                .unwrap();
            let back = remove_replace_entry(&mid, second, ReplaceOwner::GoPatches)
                .unwrap()
                .unwrap();
            assert_eq!(back, work, "{first} first");
        }
    }

    #[test]
    fn test_upsert_refreshes_socket_owned_version_bump_single_line() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.5.0", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert!(out.contains(
            "replace github.com/foo/bar v1.5.0 => ./.socket/go-patches/github.com/foo/bar@v1.5.0"
        ));
        assert!(!out.contains("bar@v1.4.2"), "old version line gone");
        // Exactly one replace for the module.
        assert_eq!(
            parse_replace_entries(&out)
                .iter()
                .filter(|e| e.module == "github.com/foo/bar")
                .count(),
            1
        );
    }

    #[test]
    fn test_upsert_refreshes_socket_owned_inside_block() {
        let gomod = "module m\n\nreplace (\n\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n)\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.5.0", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        // Still a block member (indented, no `replace ` keyword), version bumped.
        assert!(out.contains(
            "\tgithub.com/foo/bar v1.5.0 => ./.socket/go-patches/github.com/foo/bar@v1.5.0"
        ));
        assert!(out.contains("replace ("));
    }

    #[test]
    fn test_upsert_refuses_user_authored_same_version() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ../fork\n";
        assert!(
            upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR).is_err()
        );
    }

    #[test]
    fn test_upsert_allows_user_replace_at_different_version() {
        // User pins a DIFFERENT version → no conflict; ours is added alongside.
        let gomod = "module m\n\nreplace github.com/foo/bar v1.0.0 => ../fork\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert!(out.contains("replace github.com/foo/bar v1.0.0 => ../fork"));
        assert!(out.contains(
            "replace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
        ));
    }

    #[test]
    fn test_upsert_refuses_versionless_user_catchall() {
        let gomod = "module m\n\nreplace github.com/foo/bar => ../fork\n";
        assert!(
            upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR).is_err()
        );
    }

    #[test]
    fn test_upsert_allows_versionless_catchall_for_different_module() {
        // A user's version-less catch-all for a DIFFERENT module must not block
        // (or be touched by) our replace for github.com/foo/bar.
        let gomod = "module m\n\nreplace example.com/other => ../other-fork\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert!(
            out.contains("replace example.com/other => ../other-fork"),
            "user catch-all preserved"
        );
        assert!(out.contains(
            "replace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
        ));
        let entries = parse_replace_entries(&out);
        assert!(entries
            .iter()
            .any(|e| e.module == "example.com/other" && !e.socket_owned()));
        assert!(entries
            .iter()
            .any(|e| e.module == "github.com/foo/bar" && e.socket_owned()));
    }

    // ── hosted (module-to-module) replaces ───────────────────────────
    const HOSTED_MOD: &str = "patch.socket.dev/gopatch/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    #[test]
    fn test_parse_hosted_and_user_module_replace() {
        let gomod = format!(
            "module m\n\n\
             replace github.com/foo/bar v1.4.2 => {HOSTED_MOD} v1.4.2-socketpatch.1\n\
             replace example.com/qux => example.com/qux-fork v1.1.0\n"
        );
        let entries = parse_replace_entries(&gomod);
        let bar = entries
            .iter()
            .find(|e| e.module == "github.com/foo/bar")
            .unwrap();
        assert_eq!(bar.owner, Some(ReplaceOwner::Hosted));
        assert_eq!(bar.path, None);
        assert_eq!(bar.rhs_module.as_deref(), Some(HOSTED_MOD));
        assert_eq!(bar.rhs_version.as_deref(), Some("v1.4.2-socketpatch.1"));
        // A user's fork replace stays user-authored (rhs captured, no owner).
        let qux = entries
            .iter()
            .find(|e| e.module == "example.com/qux")
            .unwrap();
        assert_eq!(qux.owner, None);
        assert_eq!(qux.rhs_module.as_deref(), Some("example.com/qux-fork"));
        assert_eq!(qux.rhs_version.as_deref(), Some("v1.1.0"));
    }

    #[test]
    fn test_upsert_hosted_appends_and_is_idempotent() {
        let gomod = "module m\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n";
        let out = upsert_hosted_replace_entry(
            gomod,
            "github.com/foo/bar",
            "v1.4.2",
            HOSTED_MOD,
            "v1.4.2-socketpatch.1",
        )
        .unwrap()
        .unwrap();
        assert!(out.contains(&format!(
            "replace github.com/foo/bar v1.4.2 => {HOSTED_MOD} v1.4.2-socketpatch.1"
        )));
        assert!(out.ends_with('\n'));
        assert!(upsert_hosted_replace_entry(
            &out,
            "github.com/foo/bar",
            "v1.4.2",
            HOSTED_MOD,
            "v1.4.2-socketpatch.1",
        )
        .unwrap()
        .is_none());
        // Round-trips as socket-owned.
        let entries = parse_replace_entries(&out);
        assert_eq!(
            entries
                .iter()
                .find(|e| e.module == "github.com/foo/bar")
                .unwrap()
                .owner,
            Some(ReplaceOwner::Hosted)
        );
    }

    /// Hosted takes over a go-patches (local apply) redirect in place — the
    /// same single-write mechanism as the vendor takeover.
    #[test]
    fn test_upsert_hosted_takes_over_local_redirect() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n";
        let out = upsert_hosted_replace_entry(
            gomod,
            "github.com/foo/bar",
            "v1.4.2",
            HOSTED_MOD,
            "v1.4.2-socketpatch.1",
        )
        .unwrap()
        .unwrap();
        assert!(!out.contains("go-patches"), "old owner's path gone");
        let entries = parse_replace_entries(&out);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.module == "github.com/foo/bar")
                .count(),
            1
        );
        assert_eq!(entries[0].owner, Some(ReplaceOwner::Hosted));
    }

    /// And the reverse: a local apply/vendor upsert refreshes a hosted line in
    /// place (mode takeover), never appending a duplicate directive.
    #[test]
    fn test_upsert_path_takes_over_hosted() {
        let gomod = format!(
            "module m\n\nreplace github.com/foo/bar v1.4.2 => {HOSTED_MOD} v1.4.2-socketpatch.1\n"
        );
        let out = upsert_replace_entry(&gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap()
            .unwrap();
        assert!(!out.contains("gopatch/"), "hosted target gone");
        let entries = parse_replace_entries(&out);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.module == "github.com/foo/bar")
                .count(),
            1
        );
        assert_eq!(entries[0].owner, Some(ReplaceOwner::GoPatches));
    }

    #[test]
    fn test_upsert_hosted_refuses_user_module_replace_same_version() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => example.com/fork v9.9.9\n";
        assert!(upsert_hosted_replace_entry(
            gomod,
            "github.com/foo/bar",
            "v1.4.2",
            HOSTED_MOD,
            "v1.4.2-socketpatch.1",
        )
        .is_err());
    }

    /// A user's module-to-module replace WITHOUT an rhs version
    /// (`replace m => other.mod` — a versionless catch-all): the refusal
    /// message's target falls back to the bare rhs module path, and the lhs
    /// is rendered without a version.
    #[test]
    fn test_upsert_refuses_user_module_replace_without_rhs_version() {
        let gomod = "module m\n\nreplace github.com/foo/bar => example.com/fork\n";
        let err = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
            .unwrap_err();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert!(
            err.contains("`replace github.com/foo/bar` => example.com/fork"),
            "target named as the bare rhs module, lhs without version: {err}"
        );
    }

    #[test]
    fn test_remove_hosted_entry() {
        let gomod = format!(
            "module m\n\nreplace github.com/foo/bar v1.4.2 => {HOSTED_MOD} v1.4.2-socketpatch.1\n"
        );
        // Wrong owner: no-op.
        assert!(
            remove_replace_entry(&gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
                .unwrap()
                .is_none()
        );
        let out = remove_replace_entry(&gomod, "github.com/foo/bar", ReplaceOwner::Hosted)
            .unwrap()
            .unwrap();
        assert!(!out.contains("gopatch"));
        assert!(out.contains("module m"));
    }

    // ── cross-owner takeover + owner filtering ───────────────────────
    const VENDOR_BASE: &str = ".socket/vendor/golang/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    /// Vendor takes over an apply (go-patches) redirect: the SAME socket-owned
    /// line is rewritten in place to the vendor path — never a remove+add pair,
    /// and never a second directive for the module.
    #[test]
    fn test_upsert_cross_owner_takeover() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", VENDOR_BASE)
            .unwrap()
            .unwrap();
        assert!(!out.contains("go-patches"), "old owner's path gone");
        assert!(out.contains(&format!(
            "replace github.com/foo/bar v1.4.2 => ./{VENDOR_BASE}/github.com/foo/bar@v1.4.2"
        )));
        let entries = parse_replace_entries(&out);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.module == "github.com/foo/bar")
                .count(),
            1,
            "exactly one directive for the module"
        );
        assert_eq!(entries[0].owner, Some(ReplaceOwner::Vendor));
    }

    /// Dropping one owner's directive leaves the other owner's (and the
    /// user's) directives untouched — reconcile non-interference.
    #[test]
    fn test_remove_is_owner_filtered() {
        let gomod = format!(
            "module m\n\n\
             replace github.com/a/a v1.0.0 => ./.socket/go-patches/github.com/a/a@v1.0.0\n\
             replace github.com/b/b v2.0.0 => ./{VENDOR_BASE}/github.com/b/b@v2.0.0\n\
             replace github.com/c/c v3.0.0 => ../fork\n"
        );
        // GoPatches drop must not touch the vendor directive…
        assert!(
            remove_replace_entry(&gomod, "github.com/b/b", ReplaceOwner::GoPatches)
                .unwrap()
                .is_none(),
            "go-patches drop of a vendor-owned module is a no-op"
        );
        // …and the vendor drop must not touch the go-patches directive.
        assert!(
            remove_replace_entry(&gomod, "github.com/a/a", ReplaceOwner::Vendor)
                .unwrap()
                .is_none(),
            "vendor drop of a go-patches-owned module is a no-op"
        );
        // Matching owner removes exactly its own line.
        let out = remove_replace_entry(&gomod, "github.com/b/b", ReplaceOwner::Vendor)
            .unwrap()
            .unwrap();
        assert!(!out.contains("github.com/b/b"));
        assert!(out.contains("go-patches/github.com/a/a@v1.0.0"));
        assert!(out.contains("replace github.com/c/c v3.0.0 => ../fork"));
    }

    // ── remove ───────────────────────────────────────────────────────
    #[test]
    fn test_remove_single_line() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n";
        let out = remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert!(!out.contains("go-patches"));
        assert!(out.contains("module m"));
    }

    #[test]
    fn test_remove_block_member_prunes_empty_block() {
        let gomod = "module m\n\nreplace (\n\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n)\n";
        let out = remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert!(!out.contains("go-patches"));
        assert!(!out.contains("replace ("), "emptied block pruned");
    }

    /// A block member that doesn't parse as a replace body (no `=>`) must be
    /// kept — and COUNTED as a member, so the block is never pruned around
    /// it (dropping `replace (` / `)` while a line survives inside would
    /// corrupt go.mod).
    #[test]
    fn test_remove_block_keeps_unparsable_member() {
        let gomod = "module m\n\nreplace (\n\tgarbage-no-arrow\n\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n)\n";
        let out = remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert!(!out.contains("go-patches"), "socket member removed");
        assert_eq!(
            out, "module m\n\nreplace (\n\tgarbage-no-arrow\n)\n",
            "block delimiters + unparsable member kept verbatim"
        );
    }

    /// Blank and comment-only lines inside a `replace ( … )` block are not
    /// members: removing the only real member still prunes the block
    /// delimiters. KNOWN GAP (characterized, not endorsed): the interior
    /// blank/comment lines are stranded in place rather than removed with
    /// the block — pin today's exact output so a change is deliberate.
    #[test]
    fn test_remove_block_with_blank_and_comment_lines_prunes_block() {
        let gomod = "module m\n\nreplace (\n\n\t// note\n\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n)\n";
        let out = remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert!(!out.contains("go-patches"), "socket member removed");
        assert!(!out.contains("replace ("), "emptied block pruned");
        assert!(!out.contains(')'), "block closer pruned");
        assert_eq!(
            out, "module m\n\n\n\t// note\n",
            "interior blank + comment lines stranded (known gap)"
        );
    }

    #[test]
    fn test_remove_block_keeps_other_members() {
        let gomod = "module m\n\nreplace (\n\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n\texample.com/baz v2.0.0 => ../local-baz\n)\n";
        let out = remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert!(!out.contains("go-patches"));
        assert!(out.contains("replace ("), "block kept (still has a member)");
        assert!(out.contains("example.com/baz v2.0.0 => ../local-baz"));
    }

    #[test]
    fn test_remove_leaves_user_replace() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ../fork\n";
        assert!(
            remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
                .unwrap()
                .is_none()
        );
    }

    /// ensure→drop must restore go.mod BYTE-IDENTICAL: the upsert appends a
    /// blank stanza separator before its directive (the tidy-stable shape),
    /// so removal must take that blank back out — vendor/apply revert pins
    /// the round-trip byte-for-byte (e2e_vendor_golang_build). A blank that
    /// separates the directive from real user content below must survive.
    #[test]
    fn test_upsert_then_remove_round_trips_byte_identical() {
        for original in [
            "module m\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n",
            // No trailing blank structure at all.
            "module m\n",
        ] {
            let upserted =
                upsert_replace_entry(original, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
                    .unwrap()
                    .unwrap();
            let restored =
                remove_replace_entry(&upserted, "github.com/foo/bar", ReplaceOwner::GoPatches)
                    .unwrap()
                    .unwrap();
            assert_eq!(restored, original, "byte-identical round-trip");
            // Hosted flavor too (module-target directive).
            let upserted = upsert_hosted_replace_entry(
                original,
                "github.com/foo/bar",
                "v1.4.2",
                HOSTED_MOD,
                "v1.4.2-socketpatch.1",
            )
            .unwrap()
            .unwrap();
            let restored =
                remove_replace_entry(&upserted, "github.com/foo/bar", ReplaceOwner::Hosted)
                    .unwrap()
                    .unwrap();
            assert_eq!(restored, original, "hosted byte-identical round-trip");
        }
        // User content BELOW the directive: the separating blank stays.
        let with_tail = "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n// user note\n";
        let out = remove_replace_entry(with_tail, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .unwrap();
        assert_eq!(
            out, "module m\n\n// user note\n",
            "blank separating user content below survives"
        );
    }

    #[test]
    fn test_remove_absent_is_noop() {
        assert!(remove_replace_entry(
            "module m\n\ngo 1.21\n",
            "github.com/foo/bar",
            ReplaceOwner::GoPatches
        )
        .unwrap()
        .is_none());
    }

    // ── async round-trip ─────────────────────────────────────────────
    #[tokio::test]
    async fn test_ensure_then_read_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("go.mod"),
            "module example.com/app\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n",
        )
        .await
        .unwrap();

        assert!(ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            false
        )
        .await
        .unwrap());
        let entries = read_replace_entries(dir.path()).await;
        let bar = entries
            .iter()
            .find(|e| e.module == "github.com/foo/bar")
            .unwrap();
        assert!(bar.socket_owned());
        assert_eq!(
            bar.path.as_deref(),
            Some("./.socket/go-patches/github.com/foo/bar@v1.4.2")
        );
        // Required-version cross-check source.
        let req = read_required_versions(dir.path()).await.unwrap();
        assert_eq!(
            req.get("github.com/foo/bar").map(String::as_str),
            Some("v1.4.2")
        );

        // Idempotent on disk.
        assert!(!ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            false
        )
        .await
        .unwrap());
        // Drop.
        assert!(drop_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            ".socket/go-patches/github.com/foo/bar@v1.4.2",
            false
        )
        .await
        .unwrap());
        assert!(read_replace_entries(dir.path()).await.is_empty());
    }

    /// A drop takes the socket-owned directives of the module that point
    /// into the given directory and no other: not the directive of another
    /// version's copy, of the other owner, of another module or of the
    /// user, and not one whose target only begins with the same text.
    #[tokio::test]
    async fn test_drop_takes_only_the_directives_into_the_directory() {
        const UUID: &str = "11111111-2222-4333-8444-555555555555";
        let kept = [
            "replace example.com/m v1.1.0 => ./.socket/go-patches/example.com/m@v1.1.0",
            "replace example.com/m v1.0.0 => ./.socket/go-patches/example.com/m@v1.0.0-rc.1",
            "replace example.com/m v1.2.0 => ./.socket/vendor/golang/11111111-2222-4333-8444-555555555555/example.com/m@v1.2.0",
            "replace example.com/n v1.0.0 => ./.socket/go-patches/example.com/n@v1.0.0",
            "replace example.com/m v1.3.0 => ../fork/.socket/go-patches/example.com/m@v1.0.0",
        ];
        let taken = [
            "replace example.com/m v1.0.0 => ./.socket/go-patches/example.com/m@v1.0.0",
            // Version-less, and with a trailing separator: still this copy.
            "replace example.com/m => ./.socket/go-patches/example.com/m@v1.0.0/",
        ];
        let head = "module example.com/app\n\ngo 1.21\n";
        let body = |lines: &[&str]| format!("{head}\n{}\n", lines.join("\n"));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let all: Vec<&str> = kept.iter().chain(&taken).copied().collect();
        std::fs::write(root.join("go.mod"), body(&all)).unwrap();

        assert!(drop_replace_entry(root, "example.com/m", M_COPY, true)
            .await
            .unwrap());
        assert_eq!(
            std::fs::read_to_string(root.join("go.mod")).unwrap(),
            body(&all),
            "a dry run writes nothing"
        );
        assert!(drop_replace_entry(root, "example.com/m", M_COPY, false)
            .await
            .unwrap());
        assert_eq!(
            std::fs::read_to_string(root.join("go.mod")).unwrap(),
            body(&kept)
        );
        // The same directory in the form a `replace` spells it.
        assert!(!drop_replace_entry(
            root,
            "example.com/m",
            &replace_target_path(GO_PATCHES_DIR, "example.com/m", "v1.0.0"),
            false
        )
        .await
        .unwrap());

        // A vendored patch's uuid dir takes the directive that points
        // below it.
        let uuid_dir = format!("{GO_VENDOR_DIR}/{UUID}");
        assert!(drop_replace_entry(root, "example.com/m", &uuid_dir, false)
            .await
            .unwrap());
        let without_vendor: Vec<&str> = kept
            .iter()
            .filter(|line| !line.contains(UUID))
            .copied()
            .collect();
        assert_eq!(
            std::fs::read_to_string(root.join("go.mod")).unwrap(),
            body(&without_vendor)
        );
        // No directory names every directive.
        assert!(!drop_replace_entry(root, "example.com/m", "", false)
            .await
            .unwrap());
        assert!(!drop_replace_entry(root, "example.com/m", "./", false)
            .await
            .unwrap());
    }

    /// The undo of a record takes its owner's directive for its version,
    /// wherever a drift left it pointing, and a directive into the copy it
    /// removes; not another version's directive at another copy, and not
    /// the other owner's directive for the version.
    #[tokio::test]
    async fn test_drop_record_replace_takes_the_records_directives() {
        let kept = [
            "replace example.com/m v1.1.0 => ./.socket/go-patches/example.com/m@v1.1.0",
            "replace example.com/m v1.0.0 => ./.socket/vendor/golang/11111111-2222-4333-8444-555555555555/example.com/m@v1.0.0",
            "replace example.com/m v1.0.0 => ../fork",
        ];
        let taken = [
            // Keyed at the record's version, pointing at another copy.
            "replace example.com/m v1.0.0 => ./.socket/go-patches/example.com/m@v0.9.0",
            // Keyed at no version, pointing at the record's copy.
            "replace example.com/m => ./.socket/go-patches/example.com/m@v1.0.0",
        ];
        let head = "module example.com/app\n\ngo 1.21\n";
        let body = |lines: &[&str]| format!("{head}\n{}\n", lines.join("\n"));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let all: Vec<&str> = kept.iter().chain(&taken).copied().collect();
        std::fs::write(root.join("go.mod"), body(&all)).unwrap();

        for dry_run in [true, false] {
            let dropped = drop_record_replace(
                root,
                "example.com/m",
                "v1.0.0",
                ReplaceOwner::GoPatches,
                M_COPY,
                dry_run,
            )
            .await
            .unwrap();
            let paths: Vec<_> = dropped.iter().filter_map(|e| e.path.as_deref()).collect();
            assert_eq!(
                paths,
                [
                    "./.socket/go-patches/example.com/m@v0.9.0",
                    "./.socket/go-patches/example.com/m@v1.0.0"
                ]
            );
            let left = if dry_run { &all[..] } else { &kept[..] };
            assert_eq!(
                std::fs::read_to_string(root.join("go.mod")).unwrap(),
                body(left),
                "dry_run={dry_run}"
            );
        }
    }

    /// #393 / #458 / #531: a replace the go.work in effect would override,
    /// ignore or reject is refused, dry run included, and go.mod is left
    /// as it was.
    #[tokio::test]
    async fn test_ensure_refuses_a_replace_go_work_defeats() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let root = ws.join("app");
        let go_mod = "module example.com/app\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n";
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("go.mod"), go_mod).unwrap();
        std::fs::create_dir_all(ws.join("b")).unwrap();
        std::fs::write(
            ws.join("b/go.mod"),
            "module example.com/b\n\nreplace example.com/m v1.0.0 => ./.socket/go-patches/example.com/m@v1.0.0\n",
        )
        .unwrap();
        for (work, says) in [
            (
                "use ./app\n\nreplace example.com/m => ../fork\n",
                "go.work replaces",
            ),
            ("use ./b\n", "does not `use` this module"),
            ("use (\n\t./app\n\t./b\n)\n", "conflicting replacements"),
        ] {
            std::fs::write(ws.join("go.work"), format!("go 1.21\n\n{work}")).unwrap();
            for dry_run in [true, false] {
                let err =
                    ensure_replace_entry(&root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, dry_run)
                        .await
                        .expect_err(work);
                assert!(err.contains(says), "{err}");
            }
            assert_eq!(
                std::fs::read_to_string(root.join("go.mod")).unwrap(),
                go_mod
            );
        }
        // A workspace that uses the module and nothing else in the way.
        std::fs::write(ws.join("go.work"), "go 1.21\n\nuse ./app\n").unwrap();
        assert!(
            ensure_replace_entry(&root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
                .await
                .unwrap()
        );
    }

    /// Run at a go.work root, a shared module's replace goes into go.work
    /// (a go.mod-less root, or a module another member lists), is read
    /// back from it, and drops out of it byte for byte; a module only the
    /// root lists stays in go.mod.
    /// A symlinked go.work or go.mod is never rewritten: the atomic rename
    /// would replace the link with a regular file. apply's pre-copy gate
    /// refuses, and so does every write, dry run and removal included.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_symlinked_replace_host_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = &dir.path().join("ws");
        for m in ["a", "b"] {
            std::fs::create_dir_all(root.join(m)).unwrap();
            std::fs::write(
                root.join(m).join("go.mod"),
                format!("module example.com/{m}\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n"),
            )
            .unwrap();
        }
        let work = "go 1.22\n\nuse (\n\t./a\n\t./b\n)\n";
        let shared = dir.path().join("shared.go.work");
        std::fs::write(&shared, work).unwrap();
        std::os::unix::fs::symlink(&shared, root.join("go.work")).unwrap();
        let is_link = |p: &Path| {
            std::fs::symlink_metadata(p)
                .unwrap()
                .file_type()
                .is_symlink()
        };

        let refusal = crate::vendor::go_consumer_sync::replace_refusal(
            root,
            "example.com/m",
            "v1.0.0",
            GO_PATCHES_DIR,
        )
        .await
        .unwrap();
        assert!(refusal.contains("symbolic link"), "{refusal}");
        for dry_run in [true, false] {
            let err =
                ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, dry_run)
                    .await
                    .unwrap_err();
            assert!(err.contains("symbolic link"), "{err}");
        }
        assert!(is_link(&root.join("go.work")));
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), work);

        // A symlinked go.mod holding our replace: removal refuses too.
        std::fs::remove_file(root.join("go.work")).unwrap();
        let go_mod = "module example.com/app\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n\n\
                      replace example.com/m v1.0.0 => ./.socket/go-patches/example.com/m@v1.0.0\n";
        let real = dir.path().join("real.go.mod");
        std::fs::write(&real, go_mod).unwrap();
        std::os::unix::fs::symlink(&real, root.join("go.mod")).unwrap();
        let err = drop_replace_entry(root, "example.com/m", M_COPY, false)
            .await
            .unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
        assert!(is_link(&root.join("go.mod")));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), go_mod);
        // Nothing to change: no error.
        assert!(
            !drop_replace_entry(root, "example.com/other", M_COPY, false)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_shared_module_replace_lives_in_go_work() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let work = "go 1.22\n\nuse (\n\t./a\n\t./b\n)\n";
        std::fs::write(root.join("go.work"), work).unwrap();
        for m in ["a", "b"] {
            std::fs::create_dir_all(root.join(m)).unwrap();
            std::fs::write(
                root.join(m).join("go.mod"),
                format!("module example.com/{m}\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n"),
            )
            .unwrap();
        }
        assert!(
            ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
                .await
                .unwrap()
        );
        let line = "replace example.com/m v1.0.0 => ./.socket/go-patches/example.com/m@v1.0.0";
        assert_eq!(
            std::fs::read_to_string(root.join("go.work")).unwrap(),
            format!("{work}\n{line}\n")
        );
        assert!(!root.join("go.mod").exists());
        let entries = read_replace_entries(root).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].owner, Some(ReplaceOwner::GoPatches));
        assert!(
            !ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
                .await
                .unwrap(),
            "idempotent"
        );
        assert!(drop_replace_entry(root, "example.com/m", M_COPY, false)
            .await
            .unwrap());
        assert_eq!(std::fs::read_to_string(root.join("go.work")).unwrap(), work);

        // Beside a root module: shared with a member → go.work, and the
        // root go.mod too (a `GOWORK=off` build of the root stays
        // patched); the root's alone → go.mod.
        let work = "go 1.22\n\nuse (\n\t.\n\t./a\n)\n";
        std::fs::write(root.join("go.work"), work).unwrap();
        let go_mod = "module example.com/root\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n";
        std::fs::write(root.join("go.mod"), go_mod).unwrap();
        ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
            .await
            .unwrap();
        assert!(std::fs::read_to_string(root.join("go.work"))
            .unwrap()
            .contains(line));
        assert_eq!(
            std::fs::read_to_string(root.join("go.mod")).unwrap(),
            format!("{go_mod}\n{line}\n")
        );
        assert!(
            !ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
                .await
                .unwrap(),
            "a re-run keeps both"
        );
        drop_replace_entry(root, "example.com/m", M_COPY, false)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(root.join("go.work")).unwrap(), work);
        assert_eq!(
            std::fs::read_to_string(root.join("go.mod")).unwrap(),
            go_mod
        );
        std::fs::write(root.join("a/go.mod"), "module example.com/a\n").unwrap();
        ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(root.join("go.work")).unwrap(), work);
        assert!(std::fs::read_to_string(root.join("go.mod"))
            .unwrap()
            .contains(line));

        // Once a member lists it too, go.work gets the replace and go.mod
        // keeps its own.
        std::fs::write(
            root.join("a/go.mod"),
            "module example.com/a\n\ngo 1.21\n\nrequire example.com/m v1.0.0\n",
        )
        .unwrap();
        assert!(
            ensure_replace_entry(root, "example.com/m", "v1.0.0", GO_PATCHES_DIR, false)
                .await
                .unwrap()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("go.work")).unwrap(),
            format!("{work}\n{line}\n")
        );
        assert_eq!(
            std::fs::read_to_string(root.join("go.mod")).unwrap(),
            format!("{go_mod}\n{line}\n")
        );
    }

    #[tokio::test]
    async fn test_ensure_dry_run_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let body = "module m\n\ngo 1.21\n";
        fs::write(dir.path().join("go.mod"), body).await.unwrap();
        let changed = ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            true,
        )
        .await
        .unwrap();
        assert!(changed, "dry-run reports the change it would make");
        assert_eq!(
            fs::read_to_string(dir.path().join("go.mod")).await.unwrap(),
            body,
            "dry-run must not write"
        );
    }

    // ── atomic commit: stage+rename leaves no litter, never truncates ────────
    /// A real write must rename its `.socket-stage-*` sibling over `go.mod` and
    /// leave nothing behind — a leftover stage file (or, worse, a half-written
    /// truncated `go.mod`) is exactly the corruption the atomic writer exists to
    /// prevent. Mirrors the litter guard in `package_json/update.rs`.
    #[tokio::test]
    async fn test_ensure_leaves_no_stage_litter() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("go.mod"),
            "module example.com/app\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n",
        )
        .await
        .unwrap();

        assert!(ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            false
        )
        .await
        .unwrap());

        // Only go.mod should remain in the project root.
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["go.mod".to_string()], "no stage-file litter");
        assert!(
            !names.iter().any(|n| n.starts_with(".socket-stage-")),
            "stage file must be renamed away, not left behind"
        );
    }

    /// An overwrite must replace the whole file in one atomic step while
    /// preserving every unrelated byte (module line, `go` line, `require`s, the
    /// user's own `replace`, and comments) — the writer stages full new content
    /// and renames, never truncates-in-place.
    #[tokio::test]
    async fn test_ensure_overwrite_preserves_unrelated_content_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let original = "module example.com/app\n\ngo 1.21\n\n// keep me\nrequire github.com/foo/bar v1.4.2\n\nreplace example.com/other v2.0.0 => ../other-fork\n";
        fs::write(dir.path().join("go.mod"), original)
            .await
            .unwrap();

        assert!(ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            false
        )
        .await
        .unwrap());

        let on_disk = fs::read_to_string(dir.path().join("go.mod")).await.unwrap();
        // Our directive landed…
        assert!(on_disk.contains(
            "replace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
        ));
        // …and nothing the user authored was lost.
        assert!(on_disk.contains("module example.com/app"));
        assert!(on_disk.contains("// keep me"));
        assert!(on_disk.contains("require github.com/foo/bar v1.4.2"));
        assert!(on_disk.contains("replace example.com/other v2.0.0 => ../other-fork"));
        assert!(
            on_disk.starts_with(original),
            "original content kept verbatim as a prefix"
        );
    }

    /// `go.mod` is user-owned: editing it must not reset its permission bits
    /// (a 0600 private go.mod must not silently become umask-default 0644).
    #[cfg(unix)]
    #[tokio::test]
    async fn test_ensure_preserves_go_mod_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("go.mod");
        fs::write(&path, "module m\n\ngo 1.21\n").await.unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms).unwrap();

        assert!(ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            false
        )
        .await
        .unwrap());

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "edit must preserve go.mod permission bits");
    }

    // ── tab-separated directives (Go's lexer: any whitespace separates) ──────
    /// A hand-formatted `replace\tmodule … => …` (tab after the keyword) is
    /// valid go.mod. Upsert must recognize it as the existing socket-owned
    /// entry — appending a second directive for the same module+version makes
    /// go.mod invalid ("duplicate replacement").
    #[test]
    fn test_upsert_recognizes_tab_separated_socket_replace() {
        let gomod = "module m\n\nreplace\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n";
        let out =
            upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR).unwrap();
        // Either a no-op or an in-place normalization is fine; a duplicate is not.
        // Count raw text occurrences — parse_replace_entries can't be the
        // oracle for a form the parser itself might be blind to.
        let content = out.as_deref().unwrap_or(gomod);
        assert_eq!(
            content.matches("github.com/foo/bar v1.4.2 =>").count(),
            1,
            "must not append a duplicate replace for the module: {content:?}"
        );
        // Still a well-formed single-line directive (keyword kept).
        assert!(
            content.contains("replace")
                && content.contains(
                    "github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2"
                ),
        );
    }

    /// Same input: drop must remove the tab-separated socket-owned directive —
    /// leaving it behind strands a `replace` pointing at a copy dir the caller
    /// is about to delete.
    #[test]
    fn test_remove_tab_separated_socket_replace() {
        let gomod = "module m\n\nreplace\tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n";
        let out = remove_replace_entry(gomod, "github.com/foo/bar", ReplaceOwner::GoPatches)
            .unwrap()
            .expect("tab-separated socket replace must be removable");
        assert!(!out.contains("go-patches"));
        assert!(out.contains("module m"));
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

    /// A FIFO planted as `go.mod` must fail fast instead of wedging every
    /// caller — apply's redirect + reconcile, `--check`'s verify, and vex's
    /// directive scan all read it — forever in an `open(2)` that waits for a
    /// writer that never comes. Same `open_regular_file` guard class as the
    /// Cargo.lock / .cargo/config.toml twins. Reads stay fail-safe (empty /
    /// `None`); edits refuse loudly.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_fifo_go_mod_fails_fast_instead_of_wedging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("go.mod");
        mkfifo(&path);

        // On timeout the open is wedged in a `spawn_blocking` thread that the
        // runtime waits for on shutdown; connect a writer to release it so
        // the test can FAIL instead of hanging the whole suite.
        let deadline = std::time::Duration::from_secs(5);
        let all = async {
            (
                read_replace_entries(dir.path()).await,
                read_required_versions(dir.path()).await,
                ensure_replace_entry(
                    dir.path(),
                    "github.com/foo/bar",
                    "v1.4.2",
                    GO_PATCHES_DIR,
                    false,
                )
                .await,
                drop_replace_entry(
                    dir.path(),
                    "github.com/foo/bar",
                    ".socket/go-patches/github.com/foo/bar@v1.4.2",
                    false,
                )
                .await,
            )
        };
        let Ok((entries, versions, ensure, drop)) = tokio::time::timeout(deadline, all).await
        else {
            let _ = std::fs::OpenOptions::new().write(true).open(&path);
            panic!("go.mod reads must fail fast on a FIFO go.mod");
        };
        assert!(entries.is_empty(), "read stays fail-safe: {entries:?}");
        assert!(versions.is_none(), "version read stays fail-safe");
        assert!(ensure.is_err(), "edit refuses loudly");
        assert!(drop.is_err(), "edit refuses loudly");
    }

    /// A `go.mod` checked out with CRLF endings (git autocrlf on Windows)
    /// must keep them: the rewrite/removal paths re-join `str::lines()`
    /// output, and joining with bare `\n` LF-normalizes EVERY line — churning
    /// the user's whole file and breaking the byte-identical ensure→drop
    /// round-trip pinned above. Same contract as `setup/pypi/edit.rs`'s
    /// CRLF preservation (shared `line_endings::terminator`).
    /// #815: on a mixed go.mod the appended directive takes the file's
    /// majority line ending, not CRLF because one line has it.
    #[test]
    fn mixed_go_mod_append_takes_the_majority_line_ending() {
        for (original, eol) in [
            (
                "module m\r\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n",
                "\n",
            ),
            (
                "module m\r\n\r\ngo 1.21\n\r\nrequire github.com/foo/bar v1.4.2\r\n",
                "\r\n",
            ),
        ] {
            let upserted =
                upsert_replace_entry(original, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
                    .unwrap()
                    .unwrap();
            let appended = upserted.strip_prefix(original).expect("an append");
            assert!(appended.starts_with(eol), "{appended:?}");
            assert!(appended.ends_with(&format!("@v1.4.2{eol}")), "{appended:?}");
            assert_eq!(appended.matches('\n').count(), 2, "{appended:?}");
        }
        // An existing trailing blank line is reused even when its break is
        // the minority style: no second blank before the directive.
        let crlf_blank = "module m\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\r\n\r\n";
        let upserted =
            upsert_replace_entry(crlf_blank, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
                .unwrap()
                .unwrap();
        let appended = upserted.strip_prefix(crlf_blank).expect("an append");
        assert!(appended.starts_with("replace "), "{appended:?}");
    }

    #[test]
    fn test_crlf_go_mod_preserves_line_endings() {
        let original = "module m\r\n\r\ngo 1.21\r\n\r\nrequire github.com/foo/bar v1.4.2\r\n";

        // ensure→drop restores the CRLF file byte-identical.
        let upserted =
            upsert_replace_entry(original, "github.com/foo/bar", "v1.4.2", GO_PATCHES_DIR)
                .unwrap()
                .unwrap();
        assert!(upserted.contains("replace github.com/foo/bar v1.4.2 =>"));
        let restored =
            remove_replace_entry(&upserted, "github.com/foo/bar", ReplaceOwner::GoPatches)
                .unwrap()
                .unwrap();
        assert_eq!(restored, original, "CRLF byte-identical round-trip");

        // An in-place version bump must not LF-normalize untouched lines.
        let bumped =
            upsert_replace_entry(&upserted, "github.com/foo/bar", "v1.5.0", GO_PATCHES_DIR)
                .unwrap()
                .unwrap();
        assert!(
            bumped.contains("module m\r\n"),
            "untouched lines keep CRLF: {bumped:?}"
        );
        assert!(bumped.contains("bar@v1.5.0"));
    }

    /// Ownership is anchored at the project root: the CLI only ever writes
    /// `./.socket/vendor/golang/…` / `./.socket/go-patches/…`, so a user's
    /// replace onto ANOTHER checkout's vendored copy (`../sibling/.socket/…`,
    /// an absolute path) is user-authored and must never be rewritten or
    /// dropped by this project's vendor/apply/rollback.
    #[test]
    fn test_detect_owner_ignores_foreign_socket_dirs() {
        let foreign = format!("../sibling/{VENDOR_BASE}/github.com/foo/bar@v1.4.2");
        assert_eq!(detect_owner(&foreign), None);
        assert_eq!(
            detect_owner("/abs/repo/.socket/go-patches/github.com/foo/bar@v1.4.2"),
            None
        );
        let gomod = format!("module m\n\nreplace github.com/foo/bar v1.4.2 => {foreign}\n");
        assert!(
            upsert_replace_entry(&gomod, "github.com/foo/bar", "v1.4.2", VENDOR_BASE).is_err(),
            "a same-version user replace onto a sibling repo is a conflict, not a takeover"
        );
        assert!(
            remove_replace_entry(&gomod, "github.com/foo/bar", ReplaceOwner::Vendor)
                .unwrap()
                .is_none(),
            "vendor revert must not drop a user replace onto a sibling repo"
        );
    }

    /// Hosted ownership is the exact content-addressed module
    /// `patch.socket.dev/gopatch/<canonical uuid>` — a deeper path or a
    /// non-uuid leaf under the namespace is not something the CLI wrote.
    #[test]
    fn test_hosted_owner_requires_exact_uuid_module() {
        for rhs in [
            format!("{HOSTED_MOD}/extra"),
            "patch.socket.dev/gopatch/not-a-uuid".to_string(),
            "patch.socket.dev/gopatch/9F6B2C4E-1D3A-4F6B-8C2D-7E5A9B1C3D5F".to_string(),
        ] {
            assert!(!is_hosted_module_path(&rhs));
            let gomod = format!("module m\n\nreplace github.com/foo/bar v1.4.2 => {rhs} v1.4.2\n");
            let entries = parse_replace_entries(&gomod);
            assert_eq!(entries[0].owner, None, "{rhs} must be user-authored");
        }
        assert!(is_hosted_module_path(HOSTED_MOD));
    }

    /// A merge that leaves two socket-owned directives for one module (e.g.
    /// vendor on one branch, hosted on the other) must collapse to ONE on the
    /// next upsert — refreshing only the first leaves a duplicate, and go
    /// rejects the go.mod.
    #[test]
    fn test_upsert_collapses_duplicate_socket_directives() {
        let gomod = format!(
            "module m\n\n\
             replace github.com/foo/bar v1.4.2 => ./{VENDOR_BASE}/github.com/foo/bar@v1.4.2\n\n\
             replace github.com/foo/bar v1.4.2 => {HOSTED_MOD} v1.4.2-socketpatch.1\n"
        );
        let out = upsert_hosted_replace_entry(
            &gomod,
            "github.com/foo/bar",
            "v1.4.2",
            HOSTED_MOD,
            "v1.4.2-socketpatch.1",
        )
        .unwrap()
        .expect("the duplicate must be removed");
        let entries = parse_replace_entries(&out);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.module == "github.com/foo/bar")
                .count(),
            1,
            "exactly one directive for the module: {out:?}"
        );
        assert_eq!(entries[0].owner, Some(ReplaceOwner::Hosted));
        // A duplicate inside a block is collapsed too.
        let block = format!(
            "module m\n\nreplace (\n\
             \tgithub.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2\n\
             \tgithub.com/foo/bar v1.0.0 => {HOSTED_MOD} v1.0.0-socketpatch.1\n\
             \texample.com/baz v2.0.0 => ../local-baz\n)\n"
        );
        let out = upsert_replace_entry(&block, "github.com/foo/bar", "v1.4.2", VENDOR_BASE)
            .unwrap()
            .unwrap();
        let entries = parse_replace_entries(&out);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.module == "github.com/foo/bar")
                .count(),
            1,
            "{out:?}"
        );
        assert!(out.contains("example.com/baz v2.0.0 => ../local-baz"));
    }

    /// An in-place refresh keeps the user's trailing `// comment` on the
    /// directive (go mod tidy preserves it; so must we).
    #[test]
    fn test_upsert_refresh_keeps_trailing_comment() {
        let gomod = "module m\n\nreplace github.com/foo/bar v1.4.2 => ./.socket/go-patches/github.com/foo/bar@v1.4.2 // CVE-2026-1\n";
        let out = upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", VENDOR_BASE)
            .unwrap()
            .unwrap();
        assert!(
            out.contains(&format!(
                "replace github.com/foo/bar v1.4.2 => ./{VENDOR_BASE}/github.com/foo/bar@v1.4.2 // CVE-2026-1\n"
            )),
            "{out:?}"
        );
        // Idempotent with the comment in place.
        assert!(
            upsert_replace_entry(&out, "github.com/foo/bar", "v1.4.2", VENDOR_BASE)
                .unwrap()
                .is_none()
        );
    }

    /// go.mod allows quoted module paths (`"github.com/foo/bar"`). The
    /// parsers must unquote them, or a user's quoted same-version replace is
    /// invisible to the conflict check (a duplicate directive is appended)
    /// and a quoted `require` escapes the stale-pin cross-check.
    #[test]
    fn test_quoted_module_paths_are_unquoted() {
        let gomod = "module m\n\nrequire \"github.com/foo/bar\" v1.4.2\n\nreplace \"github.com/foo/bar\" v1.4.2 => ../fork\n";
        assert_eq!(
            parse_required_versions(gomod)
                .get("github.com/foo/bar")
                .map(String::as_str),
            Some("v1.4.2")
        );
        assert_eq!(parse_replace_entries(gomod)[0].module, "github.com/foo/bar");
        assert!(
            upsert_replace_entry(gomod, "github.com/foo/bar", "v1.4.2", VENDOR_BASE).is_err(),
            "the quoted user replace must be seen as a conflict"
        );
        let hosted = format!("module m\n\nreplace github.com/foo/bar v1.4.2 => \"{HOSTED_MOD}\" v1.4.2-socketpatch.1\n");
        let e = &parse_replace_entries(&hosted)[0];
        assert_eq!(e.owner, Some(ReplaceOwner::Hosted));
        assert_eq!(e.rhs_module.as_deref(), Some(HOSTED_MOD));
    }

    #[tokio::test]
    async fn test_ensure_missing_go_mod_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_replace_entry(
            dir.path(),
            "github.com/foo/bar",
            "v1.4.2",
            GO_PATCHES_DIR,
            false
        )
        .await
        .is_err());
    }

    // ── single-walk equivalence ──────────────────────────────────────

    /// [`for_each_directive_body`] before its step moved into
    /// [`directive_body`], verbatim.
    fn for_each_directive_body_oracle(
        content: &str,
        keyword: &str,
        mut f: impl FnMut(usize, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut in_block = false;
        for (i, raw) in content.lines().enumerate() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if in_block {
                if line == ")" {
                    in_block = false;
                } else {
                    f(i, line)?;
                }
            } else if let Some(after) = line.strip_prefix(keyword) {
                let rest = after.trim_start();
                match rest {
                    "(" => in_block = true,
                    "()" => {}
                    _ => {
                        if after.starts_with(char::is_whitespace) && !rest.is_empty() {
                            f(i, rest)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Random go.mod-grammar text: directive keywords (and near misses),
    /// block opens/closes (balanced or not), comments, blank lines, CRLF.
    fn random_go_mod(seed: u64) -> String {
        let mut rng = crate::test_rng::Rng::new(seed);
        let mut next = move |n: usize| rng.below(n);
        const PIECES: &[&str] = &[
            "replace",
            "require",
            "replacex",
            "requires",
            " ",
            "\t",
            "(",
            ")",
            "()",
            "( )",
            "m",
            "example.com/m",
            "v1.0.0",
            "=>",
            "patch.socket.dev/gopatch/00000000-0000-4000-8000-000000000001",
            "./.socket/vendor/golang/u/m@v1",
            "./.socket/go-patches/m@v1",
            "../fork",
            "// c",
            "//",
            "\r",
        ];
        let mut out = String::new();
        for _ in 0..next(40) {
            for _ in 0..next(6) {
                out.push_str(PIECES[next(PIECES.len())]);
                if next(2) == 0 {
                    out.push(' ');
                }
            }
            out.push_str(if next(4) == 0 { "\r\n" } else { "\n" });
        }
        out
    }

    #[test]
    fn directive_walk_matches_the_pre_split_walker() {
        for seed in 1..=4000u64 {
            let text = random_go_mod(seed);
            for keyword in ["replace", "require"] {
                let mut want = Vec::new();
                let _ = for_each_directive_body_oracle(&text, keyword, |i, b| {
                    want.push((i, b.to_string()));
                    Ok(())
                });
                let mut got = Vec::new();
                let _ = for_each_directive_body(&text, keyword, |i, b| {
                    got.push((i, b.to_string()));
                    Ok(())
                });
                assert_eq!(got, want, "seed {seed} {keyword}: {text:?}");
            }
        }
    }

    #[test]
    fn hosted_scan_matches_the_three_separate_reads() {
        let rhs = "patch.socket.dev/gopatch/00000000-0000-4000-8000-000000000001";
        for seed in 1..=4000u64 {
            let text = random_go_mod(seed);
            for (module, version) in [("m", "v1.0.0"), ("example.com/m", "v1.0.0"), ("m", "v2")] {
                let scan = scan_hosted_replace(&text, module, version, rhs, "v1.0.0");
                let prior = parse_replace_entries(&text)
                    .into_iter()
                    .find(|e| e.module == module && e.socket_owned());
                assert_eq!(scan.prior, prior, "seed {seed}: {text:?}");
                assert_eq!(
                    scan.required.as_ref(),
                    parse_required_versions(&text).get(module),
                    "seed {seed}: {text:?}"
                );
                let want = upsert_hosted_replace_entry(&text, module, version, rhs, "v1.0.0");
                let mut got = text.clone();
                let applied = apply_hosted_replace(&mut got, &scan, module, version, rhs, "v1.0.0");
                match (want, applied) {
                    (Err(w), Err(g)) => assert_eq!(g, w, "seed {seed}"),
                    (Ok(None), Ok(false)) => assert_eq!(got, text),
                    (Ok(Some(w)), Ok(true)) => assert_eq!(got, w, "seed {seed}"),
                    (w, g) => panic!("seed {seed}: {w:?} vs {g:?} on {text:?}"),
                }
            }
        }
    }
}
