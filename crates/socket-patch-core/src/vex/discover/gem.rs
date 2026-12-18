//! Bundler lockfiles: `Gemfile.lock` and `gems.locked` (bundler's modern
//! spelling, which the hosted rewriter edits instead of `Gemfile.lock` when
//! `gems.rb` is present). Unlike the cross-package-manager locks of rule 1,
//! the two are not alternatives that different tools install from: bundler
//! itself loads exactly ONE pair ([`bundler_loaded_lock_in`] — `gems.locked`
//! beside a `gems.rb`, else `Gemfile.lock`, unless `BUNDLE_GEMFILE` says
//! otherwise), and the hosted rewriter only edits that pair. So only the
//! loaded lock yields refs. The twin bundler ignores is still read — its
//! Socket identities stay recognized (rule 11), so a ledger claim cannot
//! attest them — and each ref it WOULD yield is
//! [`DIAG_REF_UNATTRIBUTABLE`] instead: a leftover redirected
//! `Gemfile.lock` beside `gems.rb` + `gems.locked` is never installed
//! (#736).
//!
//! ## The manifest decides, the lock names the version
//!
//! A ref is read from the lock (the exact version, the pin), but the lock
//! alone is no wiring: bundler takes a gem from the source its Gemfile
//! declaration names and treats a lock that says otherwise as out of date.
//! Verified on bundler 4.0.15 and 2.5.23 with a local index: with the
//! Gemfile's `source:` option (or `path:`) taken off and the lock's Socket
//! `GEM` (or `PATH`) section left in place, a frozen install exits 16
//! ("the list of sources changed") and an unfrozen one rewrites the lock to
//! the upstream one and installs the upstream gem, for a gem the Gemfile
//! declares and for one only another gem depends on alike. So a spec under
//! a Socket-wired section is a ref only when the manifest bundler loads
//! beside that lock (`Gemfile` for `Gemfile.lock`, `gems.rb` for
//! `gems.locked`) gives the gem that very source ([`ManifestSources`]):
//! every `gem` declaration of it carries `source: "<the section's remote>"`
//! or sits in a `source "<remote>" do` block (hosted), or carries
//! `path: "<the section's vendored dir>"` (vendored), and there is one.
//! That is what both writers leave: hosted scan appends the option to the
//! user's declaration, or adds a line for a gem the manifest did not
//! declare (5.0 / 5.1 wrote the block), and `vendor` writes the `path:`
//! (in a managed block for such a gem). Anything else is
//! [`DIAG_REF_UNATTRIBUTABLE`] and no ref: no manifest beside the lock, a
//! declaration with no source or another one, a second source-selecting
//! option beside ours (`git:` / `path:` win over `source:`). A hosted spec
//! withheld this way is still one gem version's pin in the lock, so it
//! stays among the pins `rollback` / `remove` unwind
//! ([`Discovery::shadowed`]); a vendored one is kept by its ledger entry,
//! which the diagnostic keeps from the prune GC.
//!
//! ### Loaded manifests
//!
//! A manifest that the one beside the lock loads with `eval_gemfile` is
//! part of it: bundler evaluates the loaded file in the same DSL. In a
//! monorepo a nested project's `Gemfile` loads the root one
//! (`eval_gemfile "../../Gemfile"`) while each keeps a lock of its own,
//! and the scan of the root project gives a gem its patch source there
//! ([`crate::formats::gem::loaded_project`]); the nested lock follows with
//! `bundle install` (#2908). So for a gem the manifest beside the lock
//! does not declare itself, the declarations asked are those of every
//! manifest it loads with a literal path, and of the ones those load,
//! each path read against the directory of the file that makes the call,
//! as bundler does, and only inside the repository. The rule is the same:
//! every declaration of the gem gives it the lock's source, and there is
//! one. A `path:` in a loaded manifest is read against that manifest's
//! directory.
//!
//! The loaded manifests only ever add a confirmation. A gem the manifest
//! beside the lock declares is decided by those declarations alone, as
//! before. A call is followed only when bundler is sure to make it and
//! nothing around it changes what the loaded declarations mean: not
//! under a modifier (`… if cond`), not inside a conditional or a
//! `source … do` block (a `group` block is fine), not with a path the
//! call computes. A loaded manifest above the project that makes a
//! `lockfile` call confirms nothing: the lock bundler loads is chosen
//! from the project's own files. In each of these cases a gem declared
//! only in the loaded manifest stays unattested.
//!
//! The manifest is read ONLY to confirm lock wiring, and only when the lock
//! has a Socket-wired section. It never makes a ref: a Gemfile-only wiring
//! (the "mixed" pair socket-patch 5.0 / 5.1 left on a bundler < 2.6 lock)
//! is not installed until the lock follows, and is left to the ledger
//! fallback [`super::hosted_wiring_in_files`]. Nor are its identities
//! recognized (rule 11) by that confirming read, so that fallback answers
//! as it did before.
//!
//! ## Lock grammar
//!
//! Read with the lock inventory's own model ([`GemfileLock`]): column-0
//! section headers, 2-space `remote:` keys, 4-space `specs:` entries,
//! `CHECKSUMS` and `DEPENDENCIES` pins, CRLF tolerated. A file the model
//! flags — conflict markers, indented text before the first header, or no
//! bundler section at all — is [`DIAG_LOCKFILE_UNPARSEABLE`] (bundler itself
//! refuses the first two).
//!
//! ## Hosted (`patch::redirect::rewrite_gem` / `converge_gem_lock_source`)
//!
//! The rewriter moves the patched gem's spec block out of its upstream
//! `GEM` section into a `GEM` section of its own:
//!
//! ```text
//! GEM
//!   remote: https://patch.socket.dev/patch-registry/gem/<token>/<uuid>/
//!   specs:
//!     rails (7.0.0)
//! ```
//!
//! A `GEM` section whose (single) remote is Socket-hosted
//! ([`DiscoverCtx::hosted_uuid`]) makes every spec under it a ref for that
//! uuid (the section is the patch's own compact index, which serves only the
//! patched gem — an extra spec there gets a ref too, and the CLI's record
//! match rejects it as `record_mismatch`). Stricter than the host allowlist:
//! the remote must END with `patch-registry/gem/<token>/<uuid>` (the compact
//! index root the rewriter writes), so a URL carrying only a uuid-SHAPED
//! grant token (`…/gem/<token>/`) is diagnosed rather than read as that
//! token's patch. Fail-closed cases, each a diagnostic and no ref:
//!
//! * several `remote:` lines in the section (a merged multi-source section)
//!   UNLESS the gem is source-pinned to the Socket remote — see "Merged
//!   sections" below;
//! * the same gem name locked in ANOTHER source section as well (the
//!   rewriter MOVES the spec; a duplicate is a hand-edit bundler would
//!   resolve ambiguously).
//!
//! **Platform builds.** A gem bundler locks as precompiled platform gems
//! has one spec per platform, and the rewriter moves all of them to the
//! registry of the fix's source patch (each platform gem has a patch of its
//! own, and that registry serves the patched gem of every one):
//!
//! ```text
//! GEM
//!   remote: https://patch.socket.dev/patch-registry/gem/<token>/<uuid>/
//!   specs:
//!     nokogiri (1.18.10-arm64-darwin)
//!       racc (~> 1.4)
//!     nokogiri (1.18.10-x86_64-linux-gnu)
//!       racc (~> 1.4)
//! ```
//!
//! The specs of one gem version under a Socket section of its own are ONE
//! hosted pin of `pkg:gem/<name>@<version>`, with or without the
//! ruby-platform `name (version)` beside them: one ref, as for a
//! ruby-platform gem. A platform spec anywhere else Socket wiring reaches
//! (a merged section, a vendored `PATH` section) is still
//! [`DIAG_REF_INVALID`]: no writer puts one there.
//!
//! **Integrity.** `CHECKSUMS` `  name (version) sha256=<hex>` becomes
//! [`Sha256Hex`](crate::vendor::lock_inventory::LockIntegrity::Sha256Hex).
//! A pin of several builds is pinned only when `CHECKSUMS` has a sha256 for
//! every one of them (each `name (version-<platform>)` entry holds the
//! sha256 of its own patch's gem); the ref then carries the first build's.
//! `integrity_required` is true iff the lock HAS a `CHECKSUMS` section: in
//! that era (bundler ≥ 2.6) the rewriter only converges the lock after
//! writing the patched gem's sha256, so a pin-less
//! Socket spec there is not Socket-written. A lock without `CHECKSUMS`
//! (bundler < 2.6) never carries a pin — the format has no place for one:
//! the rewriter (or bundler, on an unfrozen install) writes the Socket
//! section alone — so its refs may use the host-allowlist lockfile basis
//! alone.
//!
//! ## Merged sections (bundler ≤ 2.1 and locks that started there)
//!
//! Bundler 1.17, 2.0 and 2.1 write every rubygems source into ONE `GEM`
//! section (`SourceList#combine_rubygems_sources`). The rewriter writes
//! that layout for a lock such a bundler wrote, as bundler itself does on
//! an unfrozen install over the redirected Gemfile; such a lock reads
//! (verified on 1.17.2 / 1.17.3 / 2.0.2 / 2.1.4):
//!
//! ```text
//! GEM
//!   remote: https://rubygems.org/
//!   remote: https://patch.socket.dev/patch-registry/gem/<token>/<uuid>/
//!   specs:
//!     tiny-dep (1.0.0)
//!     vuln-gem (1.0.0)
//!       tiny-dep
//! ...
//! DEPENDENCIES
//!   vuln-gem (= 1.0.0)!
//! ```
//!
//! The section alone cannot say which remote served which spec, but bundler
//! resolves a gem declared with a `source: "<url>"` option, or inside a
//! `source "<url>" do` block, ONLY from that source, and marks it
//! source-pinned (`!`) in `DEPENDENCIES`. So a spec in a merged section is
//! a hosted ref of one of its Socket patch-registry remotes when BOTH hold:
//! `DEPENDENCIES` pins it (`name …!`) and the sibling manifest (`Gemfile`
//! for `Gemfile.lock`, `gems.rb` for `gems.locked`) gives it that remote as
//! its source: the option the rewriter appends, or the block socket-patch
//! 5.0 / 5.1 wrote. With several hosted gems the section lists one Socket
//! remote per patch, and each remote is attributed on its own. That
//! manifest is read ONLY for this cross-check — i.e. only when the lock has
//! a merged section, whose own Socket remotes already name the uuids — so a
//! Gemfile-only wiring (lock not merged) stays with the ledger fallback.
//! The manifest is read as text, not run as Ruby, so the cross-check fails
//! closed on what text cannot settle: comments are skipped, and a gem the
//! manifest ALSO gives another source (a block around the declaration, dead
//! code, a conditional branch) is not attributed.
//! The section's other specs (upstream gems) are silent; a Socket remote of
//! a merged section with no such pinned gem, or whose pinned gems the
//! section does not lock, is [`DIAG_REF_UNATTRIBUTABLE`] (the section's
//! other Socket remotes are still read).
//!
//! ## Vendored (`vendor::gem` module docs)
//!
//! ```text
//! PATH
//!   remote: .socket/vendor/gem/<uuid>/<name>-<version>
//!   specs:
//!     <name> (<version>)
//! ```
//!
//! A `PATH` section whose remote points into `.socket/vendor/` must be a
//! root-anchored `.socket/vendor/gem/<uuid>/<name>-<version>` dir
//! ([`vendor_ref`]; `./` and a trailing `/` tolerated), and each spec under
//! it must be exactly the gem that leaf names (the vendor backend names the
//! dir after the gem it replaces; [`vendored_leaf_purl`] must agree). A gem
//! bundler locked as precompiled platform gems is vendored as one prebuilt
//! tree per platform in that one dir, so its section holds a spec per
//! platform (`nokogiri (1.18.10-arm64-darwin)`, …): together they are ONE
//! vendored reference of the gem. An
//! escaping (`../`, absolute), leaf-less, non-gem, or mismatched remote is
//! [`DIAG_REF_INVALID`]. Path gems carry no sha256 (bundler writes a BARE
//! `CHECKSUMS` entry for them), so vendored refs never set
//! `locked_integrity` — the committed artifact is hashed instead.
//!
//! ## Vendored for a Bazel hub (`vendor::gem::bazel`)
//!
//! ```text
//! GEM
//!   remote: file:.socket/vendor/gem/<uuid>/
//!   specs:
//!     <name> (<version>)
//! ```
//!
//! A `GEM` section whose one remote is the directory of a patch under
//! `.socket/vendor/gem`, spelled as that relative `file:` URL, is a
//! vendored reference of the ruby-platform gem under it to the archive
//! committed at `<that directory>/gems/<name>-<version>.gem`, which is
//! where rules_ruby asks the source for it. The manifest has to give the
//! gem that source, as for a hosted one, and `CHECKSUMS` pins the archive.
//!
//! `GIT` / `PLUGIN SOURCE` sections are never Socket wiring and are ignored.

use std::collections::{BTreeSet, HashMap};

use super::{
    names_vendor_dir, simple_purl, vendor_ref, vendor_uuid_dir, vendored_leaf_purl, DiscoverCtx,
    Discovery, PatchedRef, DIAG_LOCKFILE_UNPARSEABLE, DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE,
};
use crate::crawlers::ruby_crawler::bundler_loaded_lock_in;
use crate::formats::gem::{
    bundler_manifest_for, declarations, gemfile, same_remote, split_entry, GemfileLock, Section,
    Spec, SpecLine, BUNDLER_LOCKS,
};
use crate::patch::path_safety::is_canonical_uuid;
use crate::vendor::gem::{gem_declaration_any, quoted_literal};
use crate::vendor::lock_inventory::ProjectView;

pub(crate) async fn extract(ctx: &DiscoverCtx<'_>, out: &mut Discovery) {
    let loaded = bundler_loaded_lock_in(&ctx.view).await;
    // Legacy spelling first (order only affects diagnostics).
    for file in BUNDLER_LOCKS {
        if loaded == Some(file) {
            extract_file(ctx, file, true, out).await;
            continue;
        }
        // The twin bundler ignores: read into a scratch discovery (the
        // guarded read still recognizes its identities) and explain every
        // ref it would have yielded.
        let mut ignored = Discovery::default();
        extract_file(ctx, file, false, &mut ignored).await;
        let why = match loaded {
            Some(lock) => format!("bundler loads {lock}, not {file}"),
            None => "socket-patch cannot tell which lock bundler loads here (BUNDLE_GEMFILE or \
                     BUNDLE_LOCKFILE names another file, or a Gemfile + gems.rb twin leaves it \
                     to the bundler major that runs)"
                .to_string(),
        };
        for r in ignored.refs {
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                file,
                format!(
                    "{file}: {} is wired to Socket patch {}, but {why}, so this wiring is never \
                     installed and the patch is not attested; re-run `socket-patch scan` to wire \
                     the lock bundler reads, or delete the stale {file}",
                    r.purl, r.uuid
                ),
            );
        }
    }
}

/// Every ref and diagnostic the bundler lock `file` yields on its own.
/// `confirm`: the manifest beside it must give each gem its lock source
/// (module docs, "The manifest decides"). Off for the twin bundler ignores,
/// which is only explained: its manifest may be long gone.
async fn extract_file(ctx: &DiscoverCtx<'_>, file: &str, confirm: bool, out: &mut Discovery) {
    let Some(text) = ctx.read_text(file, out).await else {
        return;
    };
    let lock = GemfileLock::parse(&text);
    let readable = lock.problems.is_empty();
    // A readable lock with a `GEM` section listing several remotes.
    let merged = readable && lock.gem_sections().any(|s| s.remotes.len() > 1);
    // One with a section that reads as Socket wiring.
    let wired = readable
        && lock.sections.iter().any(|sec| match sec.header {
            "GEM" => {
                let wires = |r: &&str| ctx.hosted_uuid(r).is_some() || names_vendor_dir(r);
                sec.remotes.iter().any(wires)
            }
            "PATH" => sec.remotes.iter().any(|r| names_vendor_dir(r)),
            _ => false,
        });
    let manifest = ManifestSources::load(
        ctx,
        bundler_manifest_for(file),
        merged,
        wired && confirm,
        out,
    )
    .await;
    let manifest = ManifestSources {
        confirm,
        ..manifest
    };
    // `(source URL, gem name)` for every `gem` the manifest gives a source
    // of its own ([`parse_source_blocks`]; see "Merged sections").
    let blocks = match manifest.text.as_deref() {
        Some(text) if merged => {
            let mut blocks = parse_source_blocks(text);
            blocks.extend(manifest.loaded_source_blocks());
            blocks
        }
        _ => Vec::new(),
    };
    extract_lock(ctx, file, &lock, &blocks, &manifest, out);
}

/// Where the manifest bundler loads beside a lock takes its gems from, as
/// far as its text says (module docs, "The manifest decides").
struct ManifestSources {
    /// The manifest's root-relative name.
    rel: &'static str,
    /// `None`: not read (the lock wires nothing), missing, or unreadable.
    text: Option<String>,
    decls: declarations::Declarations,
    /// The manifests `rel` loads with a literal `eval_gemfile`, and the
    /// ones those load (module docs, "Loaded manifests").
    loaded: Vec<LoadedManifest>,
    /// A loaded manifest that is there and is not UTF-8 text: what it
    /// declares, and what it loads, is unknown.
    loaded_unknown: Option<String>,
    /// Whether [`Self::gives`] is asked at all.
    confirm: bool,
}

/// A manifest another one loads with `eval_gemfile`: bundler evaluates it
/// in the same DSL, so its declarations are the loading manifest's too.
struct LoadedManifest {
    /// Root-relative, as the calls spell it once `.` and inner `..` are
    /// folded (`../../Gemfile` stays as written).
    rel: String,
    text: String,
    decls: declarations::Declarations,
}

impl LoadedManifest {
    /// The directory bundler reads this manifest's relative paths
    /// against, root-relative; empty for the project root.
    fn dir(&self) -> &str {
        self.rel.rsplit_once('/').map_or("", |(dir, _)| dir)
    }
}

/// How many loaded manifests one lock's confirmation reads, as the scan
/// bounds the same walk.
const LOADED_MANIFESTS: usize = 32;

/// `path`, written in a manifest of the root-relative directory `dir`,
/// as a root-relative path with `.` and inner `..` folded.
fn spelled_from(dir: &str, path: &str) -> String {
    use crate::utils::relpath::normalize_lexically_keeping_escapes;
    let joined = normalize_lexically_keeping_escapes(&std::path::Path::new(dir).join(path));
    joined.to_string_lossy().replace('\\', "/")
}

/// The manifests `text` (the manifest `rel`) loads with a literal
/// `eval_gemfile`, breadth first, each read once and quietly. Only a call
/// bundler is sure to make, with nothing around it that changes what the
/// loaded declarations mean, is followed: not one under a modifier
/// (`… if cond`) or inside any construct but a `group` block (a
/// conditional, a `source … do` block), nor a path the call computes, an
/// absolute one, or a file that is missing, unreadable or outside the
/// repository.
async fn loaded_manifests(
    ctx: &DiscoverCtx<'_>,
    rel: &str,
    text: &str,
) -> (Vec<LoadedManifest>, Option<String>) {
    use crate::formats::gem::manifest::eval_gemfile_calls;

    let mut seen: BTreeSet<String> = BTreeSet::from([rel.to_string()]);
    let mut loaded: Vec<LoadedManifest> = Vec::new();
    let mut unknown: Option<String> = None;
    // The manifest whose calls are read next; `None` is the one beside
    // the lock.
    let mut next: Option<usize> = None;
    loop {
        let (dir, text) = match next {
            None => ("", text),
            Some(i) => match loaded.get(i) {
                Some(m) => (m.dir(), m.text.as_str()),
                None => break,
            },
        };
        let mut found = Vec::new();
        for call in eval_gemfile_calls(text).0 {
            let path = call.path.as_str();
            if !call.always_made(text) {
                continue;
            }
            let rel = spelled_from(dir, path);
            if seen.len() > LOADED_MANIFESTS || !seen.insert(rel.clone()) {
                continue;
            }
            found.push(rel);
        }
        for rel in found {
            let text = match ctx.view.read_text(&rel).await {
                Ok(text) => text,
                // There, and not text this run can read: never taken for
                // a manifest that declares nothing.
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    unknown.get_or_insert(rel);
                    continue;
                }
                Err(_) => continue,
            };
            let decls = declarations::declarations(&text);
            loaded.push(LoadedManifest { rel, text, decls });
        }
        next = Some(next.map_or(0, |i| i + 1));
    }
    (loaded, unknown)
}

/// Where one `gem` declaration takes its gem from.
enum Given {
    /// No source of its own: the manifest's default one.
    Default,
    /// A `source: "<url>"` option, or the `source "<url>" do` block the
    /// declaration sits in.
    Source(String),
    /// A `path: "<dir>"` option.
    Path(String),
    /// Any other source (`git:`, a `path … do` block, …), or one the text
    /// does not settle: several source-selecting options, a value that is
    /// no plain string, a block opener that is not a one-line
    /// `source "<url>" do`.
    Other,
}

impl ManifestSources {
    /// Read `rel` when the lock needs it. A merged section's cross-check is
    /// a guarded read, as it always was (missing: nothing; unreadable: the
    /// usual diagnostic). The confirming read of a `wired` lock is quiet
    /// and recognizes nothing, so it changes no ledger verdict.
    async fn load(
        ctx: &DiscoverCtx<'_>,
        rel: &'static str,
        merged: bool,
        wired: bool,
        out: &mut Discovery,
    ) -> Self {
        let text = if merged {
            ctx.read_text(rel, out).await
        } else if wired {
            ctx.view.read_text(rel).await.ok()
        } else {
            None
        };
        let decls = text
            .as_deref()
            .map(declarations::declarations)
            .unwrap_or_default();
        // Only the confirmation asks the loaded manifests.
        let (loaded, loaded_unknown) = match text.as_deref() {
            Some(text) if wired => loaded_manifests(ctx, rel, text).await,
            _ => (Vec::new(), None),
        };
        Self {
            rel,
            text,
            decls,
            loaded,
            loaded_unknown,
            confirm: true,
        }
    }

    /// Where `decl` takes its gem from. An argument whose keys cannot be
    /// read (`**opts`) is not counted: `vendor` keeps one the user wrote
    /// after the `path:` it adds.
    fn given(text: &str, decl: &declarations::Declaration) -> Given {
        use crate::formats::gem::gemfile::NON_SOURCE_KEYS;
        use crate::formats::gem::ruby::{block_stack, BlockSource};
        use declarations::ArgKind;

        let mut selecting = decl.args.iter().filter_map(|arg| match &arg.kind {
            ArgKind::Option { key, value, .. } if !NON_SOURCE_KEYS.contains(&key.as_str()) => {
                Some((key.as_str(), value.as_deref()))
            }
            _ => None,
        });
        let own = selecting.next();
        if selecting.next().is_some() {
            return Given::Other;
        }
        let line_start = text[..decl.start].rfind('\n').map_or(0, |i| i + 1);
        let block = block_stack(text, line_start)
            .into_iter()
            .rev()
            .find(|frame| frame.source.is_some());
        match (own, block) {
            (None, None) => Given::Default,
            (Some(("source", Some(url))), None) => Given::Source(url.to_string()),
            (Some(("path", Some(dir))), None) => Given::Path(dir.to_string()),
            (None, Some(frame)) if frame.source == Some(BlockSource::Source) => {
                let opener = text[frame.opener..].lines().next().unwrap_or_default();
                source_block_opener(opener.trim())
                    .map_or(Given::Other, |url| Given::Source(url.to_string()))
            }
            _ => Given::Other,
        }
    }

    /// Why the loaded manifests confirm nothing. One of them is there
    /// and is not UTF-8 text, so the declarations bundler sees are not
    /// all known. Or one of them is above the project and makes a
    /// `lockfile` call (bundler 4), which the choice of the lock bundler
    /// loads here did not see ([`bundler_loaded_lock_in`] reads the
    /// project's files); the call picks the lock of the whole project,
    /// whichever file declares the gem.
    fn loaded_unsettled(&self) -> Option<String> {
        use crate::formats::gem::manifest::gemfile_lockfile;
        if let Some(unknown) = &self.loaded_unknown {
            return Some(format!(
                "{unknown} (which {} loads) is not UTF-8 text, so what it declares is not known",
                self.rel
            ));
        }
        let names_lock = |manifest: &&LoadedManifest| {
            manifest.rel.starts_with("../") && gemfile_lockfile(&manifest.text).is_some()
        };
        self.loaded.iter().find(names_lock).map(|manifest| {
            format!(
                "{} (which {} loads) names a lock with `lockfile`, so which lock bundler \
                 loads here is not settled",
                manifest.rel, self.rel
            )
        })
    }

    /// `(source URL, gem name)` of the loaded manifests, as
    /// [`parse_source_blocks`] reads them, for the gems the manifest
    /// beside the lock does not declare itself.
    fn loaded_source_blocks(&self) -> Vec<(String, String)> {
        if self.loaded_unsettled().is_some() {
            return Vec::new();
        }
        let loaded = self.loaded.iter();
        loaded
            .flat_map(|manifest| parse_source_blocks(&manifest.text))
            .filter(|(_, name)| self.decls.of(name).next().is_none())
            .collect()
    }

    /// The loaded manifest with a declaration whose `path:` is the lock's
    /// `remote`, a directory outside this project: bundler reads the
    /// option against that manifest's directory and writes the lock's
    /// remote against this project's.
    fn loaded_path_owner(&self, remote: &str) -> Option<&str> {
        let remote = spelled_from("", remote);
        let remote = remote.trim_end_matches('/');
        let declares = |manifest: &LoadedManifest| -> bool {
            manifest.decls.literal.iter().any(|decl| {
                matches!(
                    Self::given(&manifest.text, decl),
                    Given::Path(dir)
                        if spelled_from(manifest.dir(), &dir).trim_end_matches('/') == remote
                )
            })
        };
        self.loaded
            .iter()
            .filter(|manifest| !manifest.dir().is_empty())
            .find(|manifest| declares(manifest))
            .map(|manifest| manifest.rel.as_str())
    }

    /// `Err(why)` unless every declaration of `name` gives it the source
    /// `wiring` resolves it from, and there is one. The declarations are
    /// those of the manifest beside the lock, and, when it has none of
    /// the gem, those of the manifests it loads (module docs, "Loaded
    /// manifests").
    fn gives(&self, name: &str, wiring: &Wiring<'_>) -> Result<(), String> {
        if !self.confirm {
            return Ok(());
        }
        let rel = self.rel;
        let Some(text) = self.text.as_deref() else {
            return Err(format!("there is no readable {rel} beside it"));
        };
        let want = match wiring {
            Wiring::Hosted { remote, .. } | Wiring::Archive { remote, .. } => {
                format!("`source: \"{remote}\"`")
            }
            Wiring::Vendored(vref) => format!("`path: \"{}\"`", vref.artifact_rel),
        };
        let own = self.decls.of(name).map(|decl| (None, text, decl));
        // The loaded manifests are asked only for a gem the manifest
        // beside the lock does not declare itself.
        let ask_loaded = self.decls.of(name).next().is_none();
        let loaded = self.loaded.iter().filter(|_| ask_loaded);
        let loaded = loaded.flat_map(|manifest| {
            let text = manifest.text.as_str();
            let decls = manifest.decls.of(name);
            decls.map(move |decl| (Some(manifest), text, decl))
        });
        let mut declared = false;
        for (manifest, text, decl) in own.chain(loaded) {
            if let Some(why) = manifest.and_then(|_| self.loaded_unsettled()) {
                return Err(why);
            }
            declared = true;
            let given = Self::given(text, decl);
            let ours = match (&given, wiring) {
                (Given::Source(url), Wiring::Hosted { remote, .. })
                | (Given::Source(url), Wiring::Archive { remote, .. }) => same_remote(url, remote),
                (Given::Path(dir), Wiring::Vendored(vref)) => {
                    // Bundler reads a `path:` against the directory of
                    // the manifest that holds the declaration.
                    let dir = match manifest {
                        Some(manifest) => spelled_from(manifest.dir(), dir),
                        None => dir.clone(),
                    };
                    vendor_ref(&dir).is_some_and(|v| v.artifact_rel == vref.artifact_rel)
                }
                _ => false,
            };
            if ours {
                continue;
            }
            let from = match given {
                Given::Default => "with no source of its own".to_string(),
                Given::Source(url) => format!("with the source {url:?}"),
                Given::Path(dir) => format!("with the path {dir:?}"),
                Given::Other => "with another source, or one its text does not settle".to_string(),
            };
            let holder = match manifest {
                Some(manifest) => format!("{} (which {rel} loads)", manifest.rel),
                None => rel.to_string(),
            };
            return Err(format!("{holder} declares {name} {from}, not with {want}"));
        }
        if declared {
            return Ok(());
        }
        let loaded: Vec<&str> = self.loaded.iter().map(|m| m.rel.as_str()).collect();
        Err(match loaded.as_slice() {
            [] => format!("{rel} does not declare {name} with {want}"),
            [one] => {
                format!("neither {rel} nor {one}, which it loads, declares {name} with {want}")
            }
            several => format!(
                "neither {rel} nor the manifests it loads ({}) declare {name} with {want}",
                several.join(", ")
            ),
        })
    }
}

/// The Gemfile grammar a merged section is cross-checked with, `(source URL, gem
/// name)` for every gem the manifest gives a source of its own:
///
/// * a `gem "<name>", …, source: "<url>"` declaration, read with the ONE
///   declaration model the hosted rewriter writes it with
///   ([`declarations`]: the option on whatever line of the call it sits);
/// * a gem declared inside a `source … do` block: a line `source "<url>"
///   do` / `source('<url>') do` opens a block, a line starting with `end`
///   closes the innermost open one, and each `gem "<name>"` / `gem('<name>'…`
///   line inside a block (the vendor backend's own [`gem_declaration_any`]
///   grammar) declares a gem scoped to the INNERMOST open block, as
///   bundler's `Dsl#with_source` does. Nesting matters: socket-patch 5.0 /
///   5.1 wrapped a gem the user declared in their own `source "…" do` block
///   in a Socket block INSIDE it, so on a merged (bundler <= 2.1) lock the
///   gem is attributable only through the inner block (#1997).
///
/// A gem declared both ways is listed twice, so a reader that asks for ONE
/// source per gem refuses it. Anything else (`source` with a block
/// argument, `#` comments, and Ruby's column-0 `=begin` … `=end` block
/// comments) is ignored — this only ever ADDS a cross-check to lock
/// evidence, never creates a ref on its own.
fn parse_source_blocks(gemfile: &str) -> Vec<(String, String)> {
    parse_source_block_decls(gemfile)
        .into_iter()
        .map(|d| (d.url, d.name))
        .chain(source_option_decls(gemfile))
        .collect()
}

/// `(source URL, gem name)` for every `gem` declaration that carries a
/// `source:` option whose value is a plain string literal.
fn source_option_decls(gemfile: &str) -> Vec<(String, String)> {
    declarations::declarations(gemfile)
        .literal
        .into_iter()
        .filter_map(|decl| {
            let url = decl.source()?.1?.to_string();
            Some((url, decl.name))
        })
        .collect()
}

/// One `gem` declaration inside a `source "<url>" do … end` block.
struct BlockDecl {
    url: String,
    name: String,
    /// The declaration's argument tail (after the name's closing quote).
    tail: String,
}

/// [`parse_source_blocks`] keeping each declaration's argument tail.
fn parse_source_block_decls(gemfile: &str) -> Vec<BlockDecl> {
    let mut out = Vec::new();
    // The open `source … do` blocks, innermost last.
    let mut open: Vec<String> = Vec::new();
    let mut block_comment = false;
    for raw in gemfile.lines() {
        // `=begin` / `=end` must start at column 0 and be followed by
        // whitespace or the end of the line (Ruby's own rule).
        let marker = |word: &str| {
            raw.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        };
        if block_comment {
            block_comment = !marker("=end");
            continue;
        }
        if marker("=begin") {
            block_comment = true;
            continue;
        }
        let line = raw.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(url) = source_block_opener(line) {
            open.push(url.to_string());
            continue;
        }
        let Some(url) = open.last() else {
            continue;
        };
        if line == "end" || line.starts_with("end ") || line.starts_with("end#") {
            open.pop();
            continue;
        }
        if let Some(decl) = gem_declaration_any(line) {
            out.push(BlockDecl {
                url: url.clone(),
                name: decl.name.to_string(),
                tail: decl.rest.to_string(),
            });
        }
    }
    out
}

/// The URL of a trimmed Gemfile line that opens a `source "<url>" do` /
/// `source('<url>') do` block (a trailing `#` comment allowed), else `None`.
fn source_block_opener(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("source")?.trim_start();
    let (rest, paren) = match rest.strip_prefix('(') {
        Some(r) => (r.trim_start(), true),
        None => (rest, false),
    };
    let (_, url, tail) = quoted_literal(rest)?;
    let tail = tail.trim_start();
    let tail = if paren {
        tail.strip_prefix(')')?.trim_start()
    } else {
        tail
    };
    let tail = tail.split('#').next().unwrap_or_default().trim_end();
    (tail == "do").then_some(url)
}

/// Whether the bundler manifest text `gemfile` still routes a gem to patch
/// `uuid`'s registry: `gem_name` (any gem when `None`) given the source
/// `<…/patch-registry/gem/<token>/<uuid>>` ([`is_patch_registry_index`],
/// host-agnostic) by a `source:` option or a `source … do` block, read with
/// the ONE Gemfile grammar ([`parse_source_blocks`] — `#` and `=begin` …
/// `=end` comments are not wiring). Ledger liveness asks it for records
/// whose host is outside the discovery allowlist, so commented-out wiring
/// never keeps one alive.
pub(crate) fn gemfile_source_block_pins(gemfile: &str, uuid: &str, gem_name: Option<&str>) -> bool {
    parse_source_blocks(gemfile)
        .iter()
        .any(|(url, name)| gem_name.is_none_or(|g| g == name) && is_patch_registry_index(url, uuid))
}

/// Whether hosted `remote` is the patch's compact-index root:
/// `…/patch-registry/gem/<token>/<uuid>[/]`, `uuid` the LAST path level,
/// no query or fragment.
fn is_patch_registry_index(remote: &str, uuid: &str) -> bool {
    patch_registry_uuid(remote).is_some_and(|u| u == uuid)
}

/// The patch uuid of a compact-index root
/// `…/patch-registry/gem/<token>/<uuid>[/]` (no query or fragment): its
/// last path level.
fn patch_registry_uuid(remote: &str) -> Option<String> {
    let url = reqwest::Url::parse(remote).ok()?;
    if url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    let segments: Vec<&str> = url.path_segments()?.filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        [.., "patch-registry", "gem", token, last] if !token.is_empty() => Some(last.to_string()),
        _ => None,
    }
}

/// The gems the manifest of the lock bundler loads (`Gemfile` for
/// `Gemfile.lock`, `gems.rb` for `gems.locked`) pins to a Socket patch by
/// giving them the source `<…/patch-registry/gem/<token>/<uuid>/>`, as
/// `(pkg:gem/<name>@<version>, uuid)`.
///
/// This is hosted wiring the lock may not hold: socket-patch 5.0 / 5.1
/// rewrote only the manifest on a lock with no `CHECKSUMS` section and left
/// the lock for the next unfrozen `bundle install`, and a lock checked out
/// or regenerated without its manifest disagrees the same way. Lockfile
/// discovery has no ref for such a pin. Discovery stays lock-only (the pin
/// is not installed until the lock follows, so it is never VEX evidence);
/// this is for the gradual rollout's recorded view, which must count the
/// pin a run already wrote as recorded or every capped re-scan spends a
/// NEW slot on it again (#1224).
///
/// Only the shapes the rewriter writes count, read with discovery's
/// Gemfile grammar, each with a canonical uuid and no other source for the
/// same gem: a 5.0 / 5.1 block declaring one exact version (`gem "x",
/// "1.0.0"`) with no source-selecting option, and a `source:` option on a
/// declaration of a gem the lock resolves at one version (the declaration
/// keeps the user's own requirement, so the lock names the version).
pub async fn manifest_source_pins(view: &ProjectView<'_>) -> Vec<(String, String)> {
    let Some(lock) = bundler_loaded_lock_in(view).await else {
        return Vec::new();
    };
    let Ok(text) = view.read_text(bundler_manifest_for(lock)).await else {
        return Vec::new();
    };
    let decls = parse_source_block_decls(&text);
    let mut pins = BTreeSet::new();
    for d in &decls {
        let Some(uuid) = patch_registry_uuid(&d.url).filter(|u| is_canonical_uuid(u)) else {
            continue;
        };
        if decls
            .iter()
            .any(|o| o.name == d.name && !same_remote(&o.url, &d.url))
            || gemfile::source_option(&d.tail).is_some()
        {
            continue;
        }
        let Some(version) = gemfile::exact_version(&d.tail) else {
            continue;
        };
        pins.insert((format!("pkg:gem/{}@{version}", d.name), uuid));
    }
    let options = source_option_decls(&text);
    if options.is_empty() {
        return pins.into_iter().collect();
    }
    let lock_text = view.read_text(lock).await.unwrap_or_default();
    let locked = GemfileLock::parse(&lock_text);
    for (url, name) in &options {
        let Some(uuid) = patch_registry_uuid(url).filter(|u| is_canonical_uuid(u)) else {
            continue;
        };
        if decls.iter().any(|o| &o.name == name)
            || options.iter().filter(|(_, n)| n == name).count() != 1
        {
            continue;
        }
        // Any build names the version: a gem locked as precompiled
        // platform builds has no ruby-platform spec to read it from, and a
        // hosted pin of one is a recorded pin like any other.
        let versions: BTreeSet<&str> = locked
            .gem_sections()
            .flat_map(|section| section.specs.iter().filter_map(|line| line.parsed))
            .filter(|spec| spec.name == name)
            .map(|spec| spec.version)
            .collect();
        if let [version] = versions.into_iter().collect::<Vec<_>>().as_slice() {
            pins.insert((format!("pkg:gem/{name}@{version}"), uuid));
        }
    }
    pins.into_iter().collect()
}

/// One lock file: every Socket-wired `GEM` (hosted) and `PATH` (vendored)
/// section, see the module docs.
fn extract_lock(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    lock: &GemfileLock<'_>,
    blocks: &[(String, String)],
    manifest: &ManifestSources,
    out: &mut Discovery,
) {
    if let Some(why) = lock.problems.first() {
        out.diag(
            DIAG_LOCKFILE_UNPARSEABLE,
            file,
            format!("{file} is not a readable Bundler lockfile: {why}"),
        );
        return;
    }
    // Gem name -> the source sections locking it (a patched gem must be
    // locked by exactly one).
    let mut owners: HashMap<&str, BTreeSet<usize>> = HashMap::new();
    for (idx, sec) in lock.sections.iter().enumerate() {
        for spec in sec.specs.iter().filter_map(|s| s.parsed) {
            owners.entry(spec.name).or_default().insert(idx);
        }
    }
    for sec in &lock.sections {
        let wirings = match sec.header {
            "GEM" => hosted_wirings(ctx, file, lock, sec, blocks, out),
            "PATH" => vendored_wiring(file, sec, manifest, out)
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        for wiring in &wirings {
            section_refs(file, lock, &owners, sec, wiring, manifest, out);
        }
    }
}

/// Every ref one Socket-wired section yields under `wiring`.
fn section_refs(
    file: &str,
    lock: &GemfileLock<'_>,
    owners: &HashMap<&str, BTreeSet<usize>>,
    sec: &Section<'_>,
    wiring: &Wiring<'_>,
    manifest: &ManifestSources,
    out: &mut Discovery,
) {
    if sec.specs.is_empty() {
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{file}: line {}: {} section for Socket patch {} locks no gems",
                sec.line_no,
                sec.header,
                wiring.uuid()
            ),
        );
        return;
    }
    let only = match wiring {
        Wiring::Hosted {
            only: Some(only), ..
        } => Some(only),
        _ => None,
    };
    let mut matched = false;
    // The gem versions a hosted section of its own already yielded: a gem
    // locked as platform builds has one spec per platform, and they are one
    // pin (module docs, "Platform builds").
    let own_hosted = matches!(wiring, Wiring::Hosted { only: None, .. });
    let mut pinned: BTreeSet<(&str, &str)> = BTreeSet::new();
    for line in &sec.specs {
        // Merged section: only the gems source-pinned to the Socket remote
        // are its; the rest came from the other remotes.
        if only.is_some_and(|only| !line.parsed.is_some_and(|s| only.contains(s.name))) {
            continue;
        }
        matched = true;
        if let Some(spec) = line.parsed.filter(|_| own_hosted) {
            if !pinned.insert((spec.name, spec.version)) {
                continue;
            }
        }
        spec_ref(file, lock, owners, sec, line, wiring, manifest, out);
    }
    if let Some(only) = only.filter(|_| !matched) {
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{file}: line {}: the gems source-pinned to Socket patch {} ({}) are not \
                 locked in this merged GEM section",
                sec.line_no,
                wiring.uuid(),
                only.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }
}

/// What a Socket-wired source section resolves its specs to.
enum Wiring<'t> {
    /// `only`: in a merged multi-remote section, the gem names attributed
    /// to the Socket remote (`None` = the section's own single remote).
    Hosted {
        remote: &'t str,
        uuid: String,
        only: Option<BTreeSet<String>>,
    },
    Vendored(super::VendorRef),
    /// The directory of a patch as a `GEM` section's one remote: the gem
    /// is committed there as its archive (module docs, "Vendored for a
    /// Bazel hub").
    Archive {
        remote: &'t str,
        uuid: String,
    },
}

impl Wiring<'_> {
    fn uuid(&self) -> &str {
        match self {
            Wiring::Hosted { uuid, .. } | Wiring::Archive { uuid, .. } => uuid,
            Wiring::Vendored(vref) => &vref.uuid,
        }
    }
}

/// A `GEM` section's Socket-hosted wirings: one per Socket remote, so a
/// merged section (module docs) with several hosted gems yields each of
/// them. Empty when the section has no usable Socket remote (diagnosed when
/// it is Socket-shaped but unusable).
fn hosted_wirings<'t>(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    lock: &GemfileLock<'t>,
    sec: &Section<'t>,
    blocks: &[(String, String)],
    out: &mut Discovery,
) -> Vec<Wiring<'t>> {
    if let [remote] = sec.remotes.as_slice() {
        let uuid = vendor_uuid_dir(remote).filter(|(eco, _)| eco == "gem");
        let uuid = uuid.filter(|(_, uuid)| *remote == format!("file:.socket/vendor/gem/{uuid}/"));
        if let Some((_, uuid)) = uuid {
            return vec![Wiring::Archive { remote, uuid }];
        }
    }
    for remote in sec.remotes.iter().filter(|r| names_vendor_dir(r)) {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{file}: line {}: GEM remote {remote:?} names a vendored path; vendored gems \
                 are wired through a PATH section",
                sec.line_no
            ),
        );
    }
    let socket: Vec<(&'t str, String)> = sec
        .remotes
        .iter()
        .filter_map(|r| ctx.hosted_uuid(r).map(|uuid| (*r, uuid)))
        .collect();
    let merged = sec.remotes.len() != 1;
    let mut wirings = Vec::new();
    for (remote, uuid) in socket {
        if !is_patch_registry_index(remote, &uuid) {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: line {}: GEM remote {remote:?} is on the Socket patch server but \
                     is not a patch-registry/gem/<token>/<uuid>/ index",
                    sec.line_no
                ),
            );
            continue;
        }
        let mut only = None;
        if merged {
            // A merged section (module docs): attributable only per gem,
            // through the source pin to THIS Socket remote. A gem the
            // manifest ALSO declares in a block for another source is
            // ambiguous (the reader sees text, not which branch Ruby runs),
            // so it is not attributed to any Socket remote.
            let pinned: BTreeSet<String> = blocks
                .iter()
                .filter(|(url, name)| {
                    same_remote(url, remote)
                        && lock.pinned.contains(name.as_str())
                        && blocks
                            .iter()
                            .all(|(u, n)| n != name || same_remote(u, remote))
                })
                .map(|(_, name)| name.clone())
                .collect();
            if pinned.is_empty() {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    file,
                    format!(
                        "{file}: line {}: GEM section lists {} remotes (a merged multi-source \
                         lock), and no gem in it is source-pinned to Socket patch {uuid} \
                         ({remote}) by both DEPENDENCIES (`!`) and a {} `source … do` block, \
                         so its gems cannot be tied to the patch",
                        sec.line_no,
                        sec.remotes.len(),
                        bundler_manifest_for(file)
                    ),
                );
                continue;
            }
            only = Some(pinned);
        }
        wirings.push(Wiring::Hosted { remote, uuid, only });
    }
    wirings
}

/// A `PATH` section's vendored wiring, or `None` (diagnosed when it points
/// into `.socket/vendor/` but is not a usable gem artifact dir).
fn vendored_wiring<'t>(
    file: &str,
    sec: &Section<'t>,
    manifest: &ManifestSources,
    out: &mut Discovery,
) -> Option<Wiring<'t>> {
    let remote = *sec.remotes.iter().find(|r| names_vendor_dir(r))?;
    if sec.remotes.len() != 1 {
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{file}: line {}: PATH section lists {} remotes, so its gems cannot be tied to \
                 the vendored dir {remote:?}",
                sec.line_no,
                sec.remotes.len()
            ),
        );
        return None;
    }
    match vendor_ref(remote).filter(|v| v.eco == "gem" && !v.leaf.contains('/')) {
        Some(vref) => Some(Wiring::Vendored(vref)),
        None => {
            // The copy of another project, whose manifest this one loads
            // (module docs, "Loaded manifests"): the lock is as bundler
            // wrote it, and the copy is that project's to attest.
            let detail = match manifest.loaded_path_owner(remote) {
                Some(owner) => format!(
                    "{file}: line {}: PATH remote {remote:?} is the vendored copy that {owner} \
                     declares, and {} loads {owner} with `eval_gemfile`: the copy belongs to \
                     the project of {owner}, so it is not attested here; run `socket-patch \
                     vex` in that project for its statement",
                    sec.line_no, manifest.rel
                ),
                None => format!(
                    "{file}: line {}: PATH remote {remote:?} is not a \
                     .socket/vendor/gem/<uuid>/<name>-<version> dir inside the project",
                    sec.line_no
                ),
            };
            out.diag(DIAG_REF_INVALID, file, detail);
            None
        }
    }
}

/// The content pin the lock records for the hosted gem version `spec`
/// names in `sec`: the `CHECKSUMS` sha256 of its one build, or, for a gem
/// locked as several builds (module docs, "Platform builds"), of the first
/// one when every build has one. `None` when any build is unpinned: bundler
/// installs whichever build matches the machine, so one bare entry leaves
/// the bytes of that platform open.
fn hosted_integrity(
    lock: &GemfileLock<'_>,
    sec: &Section<'_>,
    spec: Spec<'_>,
) -> Option<crate::vendor::lock_inventory::LockIntegrity> {
    let mut pins = sec
        .specs
        .iter()
        .filter(|line| {
            line.parsed
                .is_some_and(|s| s.name == spec.name && s.version == spec.version)
        })
        .map(|line| {
            let (name, token, _) = split_entry(line.raw)?;
            lock.integrity(name, token)
        });
    let first = pins.next()??;
    pins.all(|pin| pin.is_some()).then_some(first)
}

/// Validate one spec under a Socket-wired section `sec` and push its ref.
#[allow(clippy::too_many_arguments)]
fn spec_ref(
    file: &str,
    lock: &GemfileLock<'_>,
    owners: &HashMap<&str, BTreeSet<usize>>,
    sec: &Section<'_>,
    line: &SpecLine<'_>,
    wiring: &Wiring<'_>,
    manifest: &ManifestSources,
    out: &mut Discovery,
) {
    let uuid = wiring.uuid();
    let at = format!("{file}: line {}", line.line_no);
    let Some(spec) = line.parsed else {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{at}: spec {:?} wired to Socket patch {uuid} is not a `name (version)` entry",
                line.raw
            ),
        );
        return;
    };
    // A platform build is hosted wiring only in a Socket section of the
    // gem's own, where the rewriter moves every build of the version.
    // A vendored `PATH` section holds one spec per platform of a gem
    // vendored as precompiled platform gems (`vendor::gem`): its dir has a
    // prebuild tree for each, so every one of them is the same reference
    // to the one artifact ([`Discovery::push`] keeps one).
    let hosted = matches!(wiring, Wiring::Hosted { .. });
    let own_hosted = matches!(wiring, Wiring::Hosted { only: None, .. });
    if let Some(platform) = spec.platform.filter(|_| hosted && !own_hosted) {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{at}: {} {} is locked for platform {platform:?}; Socket patches wire a \
                 platform build only through a patch-registry GEM section of its own",
                spec.name, spec.version
            ),
        );
        return;
    }
    if owners.get(spec.name).is_some_and(|o| o.len() > 1) {
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{at}: {} is locked by more than one source section, so Socket patch {uuid} \
                 cannot be tied to the gem bundler installs",
                spec.name
            ),
        );
        return;
    }
    let Some(purl) = simple_purl("gem", spec.name, spec.version) else {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{at}: spec {:?} wired to Socket patch {uuid} has unsafe coordinates",
                line.raw
            ),
        );
        return;
    };
    // The lock names the version; the manifest decides the source.
    let coords = (spec.name, spec.version);
    match wiring {
        Wiring::Hosted { remote, uuid, .. } => {
            let pin = PatchedRef::hosted(
                purl,
                uuid.clone(),
                file,
                Some(*remote),
                if own_hosted {
                    hosted_integrity(lock, sec, spec)
                } else {
                    lock.integrity(spec.name, spec.version)
                },
                lock.has_checksums(),
            );
            if manifest_confirms(file, &at, coords, wiring, manifest, out) {
                out.push(pin);
            } else {
                // Not what bundler installs, but still one gem version's
                // pin in the lock: the management commands unwind it.
                out.shadow(pin);
            }
        }
        Wiring::Archive { remote, .. } => {
            let archive = format!("{remote}gems/{}-{}.gem", spec.name, spec.version);
            let Some(vref) = vendor_ref(&archive).filter(|_| spec.platform.is_none()) else {
                out.diag(
                    DIAG_REF_INVALID,
                    file,
                    format!("{at}: {purl} is locked from {remote:?}, which holds no such gem"),
                );
                return;
            };
            if manifest_confirms(file, &at, coords, wiring, manifest, out) {
                let pin = lock.integrity(spec.name, spec.version);
                out.push(PatchedRef::vendored(purl, &vref, file, pin));
            }
        }
        Wiring::Vendored(vref) => {
            let leaf = format!("{}-{}", spec.name, spec.version);
            if vref.leaf != leaf
                || vendored_leaf_purl("gem", &vref.leaf).as_deref() != Some(purl.as_str())
            {
                out.diag(
                    DIAG_REF_INVALID,
                    file,
                    format!(
                        "{at}: {purl} is locked from {:?}, which is not that gem's vendored dir",
                        vref.artifact_rel
                    ),
                );
                return;
            }
            if !manifest_confirms(file, &at, coords, wiring, manifest, out) {
                return;
            }
            out.push(PatchedRef::vendored(purl, vref, file, None));
        }
    }
}

/// Why the spec `name (version)` at `at`, locked under `wiring`, is no ref:
/// the manifest does not give the gem that source
/// ([`ManifestSources::gives`]). Diagnosed; `true` when it is one.
fn manifest_confirms(
    file: &str,
    at: &str,
    (name, version): (&str, &str),
    wiring: &Wiring<'_>,
    manifest: &ManifestSources,
    out: &mut Discovery,
) -> bool {
    let Err(why) = manifest.gives(name, wiring) else {
        return true;
    };
    // The hosted rewriter refuses a gem whose DEPENDENCIES entry is still
    // source-pinned, so the lock has to follow the manifest first.
    let rewire = match wiring {
        Wiring::Hosted { .. } => "socket-patch scan",
        Wiring::Vendored(_) | Wiring::Archive { .. } => "socket-patch vendor",
    };
    let rel = manifest.rel;
    out.diag(
        DIAG_REF_UNATTRIBUTABLE,
        file,
        format!(
            "{at}: {name} {version} is locked from Socket patch {}, but {why}. Bundler takes a \
             gem from the source its {rel} declaration names, so it installs {name} from there \
             and rewrites this lock (a frozen install fails); not attested. To patch it again, \
             run `bundle install` once without frozen mode so the lock follows the {rel}, then \
             re-run `{rewire}`",
            wiring.uuid(),
        ),
    );
    false
}

#[cfg(test)]
mod tests {
    use super::super::{testing::*, *};

    async fn run(p: &Project) -> Discovery {
        p.run(|c, o| Box::pin(super::extract(c, o))).await
    }

    const SHA_A: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    const SHA_UP: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// `https://patch.socket.dev/patch-registry/gem/<TOKEN>/<uuid>/` — the
    /// production compact-index root (uuid-shaped grant token first).
    fn index(uuid: &str) -> String {
        format!("https://patch.socket.dev/patch-registry/gem/{TOKEN}/{uuid}/")
    }

    fn vendored_rel(uuid: &str, leaf: &str) -> String {
        format!(".socket/vendor/gem/{uuid}/{leaf}")
    }

    /// A manifest holding `decls`, one `gem` declaration per line, under a
    /// rubygems.org default source.
    fn manifest(decls: &[String]) -> String {
        format!("source \"https://rubygems.org\"\n\n{}\n", decls.join("\n"))
    }

    /// The declaration hosted scan leaves for `name`: the user's own, with
    /// the patch registry of `uuid` as its `source:`.
    fn hosted_decl(name: &str, uuid: &str) -> String {
        format!("gem \"{name}\", source: \"{}\"", index(uuid))
    }

    /// The declaration `vendor` leaves for the copy at `rel`.
    fn vendored_decl(name: &str, version: &str, rel: &str) -> String {
        format!("gem \"{name}\", \"{version}\", path: \"{rel}\"")
    }

    /// `is_patch_registry_index` reads URL path segments while the
    /// rewriter's `grant_token_path_segment` reads the raw string, and they
    /// disagree on an empty path level before the uuid — so the index check
    /// is its own rule, not the grant-token one.
    #[test]
    fn patch_registry_index_is_not_the_grant_token_rule() {
        let url = format!("https://patch.socket.dev/patch-registry/gem/{TOKEN}//{UUID_A}/");
        assert!(super::is_patch_registry_index(&url, UUID_A));
        assert_eq!(
            crate::patch::redirect::grant_token_path_segment(&url, UUID_A),
            None
        );
    }

    async fn manifest_pins(files: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut project = crate::vendor::lock_inventory::MemoryProject::new();
        for (rel, text) in files {
            project.insert_text(*rel, *text);
        }
        super::manifest_source_pins(&super::ProjectView::Memory(&project)).await
    }

    /// The pre-2.6 mixed pair: the rewriter pinned the Gemfile only and left
    /// the CHECKSUMS-less lock on rubygems. Discovery has no ref for it, but
    /// the rollout's recorded view must see the pin (#1224).
    const MIXED_LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    \
                              rails (7.0.0)\n    tiny (1.0.0)\n\nPLATFORMS\n  ruby\n\n\
                              DEPENDENCIES\n  rails (= 7.0.0)\n  tiny\n";

    #[tokio::test]
    async fn gemfile_only_pin_is_a_manifest_source_pin() {
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\nsource \"{}\" do\n  gem \"rails\", \"7.0.0\", \
             require: false\nend\n\nsource \"{}\" do\n  gem 'tiny', '= 1.0.0'\nend\n",
            index(UUID_A),
            index(UUID_B)
        );
        let pins = manifest_pins(&[("Gemfile", &gemfile), ("Gemfile.lock", MIXED_LOCK)]).await;
        assert_eq!(
            pins,
            [
                ("pkg:gem/rails@7.0.0".to_string(), UUID_A.to_string()),
                ("pkg:gem/tiny@1.0.0".to_string(), UUID_B.to_string()),
            ]
        );
        // Lockfile discovery itself stays lock-only: no ref, no lockless pin.
        let p = Project::new();
        p.write("Gemfile", &gemfile);
        p.write("Gemfile.lock", MIXED_LOCK);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(out.unlocked_pins.is_empty(), "{:#?}", out.unlocked_pins);
    }

    /// Only the shape the rewriter writes, in the manifest bundler loads.
    #[tokio::test]
    async fn manifest_source_pins_fail_closed() {
        let block =
            |uuid: &str, decl: &str| format!("source \"{}\" do\n  {decl}\nend\n", index(uuid));
        for (case, gemfile) in [
            // A range, no version, a source-selecting option.
            block(UUID_A, "gem \"rails\", \"~> 7.0\""),
            block(UUID_A, "gem \"rails\""),
            block(UUID_A, "gem \"rails\", \"7.0.0\", path: \"../rails\""),
            // Commented out, in either comment style.
            format!("# {}", block(UUID_A, "gem \"rails\", \"7.0.0\"")),
            format!(
                "=begin\n{}=end\n",
                block(UUID_A, "gem \"rails\", \"7.0.0\"")
            ),
            // Not a patch-registry root, or not a canonical uuid.
            "source \"https://gems.example.com/\" do\n  gem \"rails\", \"7.0.0\"\nend\n".into(),
            block("not-a-uuid", "gem \"rails\", \"7.0.0\""),
            // The same gem in a block for another source too.
            format!(
                "{}source \"https://gems.example.com/\" do\n  gem \"rails\", \"7.0.0\"\nend\n",
                block(UUID_A, "gem \"rails\", \"7.0.0\"")
            ),
        ]
        .iter()
        .enumerate()
        {
            let pins =
                manifest_pins(&[("Gemfile", gemfile.as_str()), ("Gemfile.lock", MIXED_LOCK)]).await;
            assert!(pins.is_empty(), "case {case} must yield no pin");
        }
        // bundler loads gems.rb + gems.locked: a leftover Gemfile is not read.
        let gemfile = block(UUID_A, "gem \"rails\", \"7.0.0\"");
        let pins = manifest_pins(&[
            ("Gemfile", &gemfile),
            (
                "gems.rb",
                "source \"https://rubygems.org\"\ngem \"rails\"\n",
            ),
            ("gems.locked", MIXED_LOCK),
        ])
        .await;
        assert!(
            pins.is_empty(),
            "a Gemfile bundler does not load must yield no pin"
        );
        let pins = manifest_pins(&[("gems.rb", &gemfile), ("gems.locked", MIXED_LOCK)]).await;
        assert_eq!(
            pins,
            [("pkg:gem/rails@7.0.0".to_string(), UUID_A.to_string())]
        );
    }

    /// The option form on a lock that does not follow it (checked out or
    /// regenerated without its Gemfile): the pin is recorded with the
    /// version the lock resolves, since the declaration keeps the user's
    /// own requirement. A computed source, a gem the manifest gives two
    /// sources, a gem the lock does not resolve at one version, a uuid that
    /// is not canonical and a comment yield nothing.
    #[tokio::test]
    async fn source_option_pin_is_a_manifest_source_pin() {
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\ngem \"rails\", \"~> 7.0\",\n    require: false, \
             source: \"{}\" # web\ngem 'tiny', source: '{}'\n",
            index(UUID_A),
            index(UUID_B)
        );
        let pins = manifest_pins(&[("Gemfile", &gemfile), ("Gemfile.lock", MIXED_LOCK)]).await;
        assert_eq!(
            pins,
            [
                ("pkg:gem/rails@7.0.0".to_string(), UUID_A.to_string()),
                ("pkg:gem/tiny@1.0.0".to_string(), UUID_B.to_string()),
            ]
        );
        for (case, gemfile) in [
            "gem \"rails\", source: SOCKET\n".to_string(),
            format!("# gem \"rails\", source: \"{}\"\n", index(UUID_A)),
            format!("gem \"rails\", source: \"{}\"\n", index("not-a-uuid")),
            "gem \"rails\", source: \"https://gems.example.com/\"\n".to_string(),
            format!("gem \"absent\", source: \"{}\"\n", index(UUID_A)),
            format!(
                "source \"https://gems.example.com/\" do\n  gem \"rails\", source: \"{}\"\nend\n",
                index(UUID_A)
            ),
            format!(
                "gem \"rails\", source: \"{}\"\ngem \"rails\", source: \"{}\"\n",
                index(UUID_A),
                index(UUID_B)
            ),
        ]
        .iter()
        .enumerate()
        {
            let pins =
                manifest_pins(&[("Gemfile", gemfile.as_str()), ("Gemfile.lock", MIXED_LOCK)]).await;
            assert!(pins.is_empty(), "case {case} must yield no pin: {pins:?}");
        }
    }

    /// The option form converged by the rewriter (or by `bundle lock`): the
    /// spec sits in a `GEM` section of its own and attests from the lock
    /// under the same rule as the 5.0 / 5.1 block form: the manifest gives
    /// the gem the section's remote either way.
    #[tokio::test]
    async fn source_option_pair_attests_like_the_block_pair() {
        let lock = format!(
            "GEM\n  remote: {}\n  specs:\n    rails (7.0.0)\n\nGEM\n  remote: \
             https://rubygems.org/\n  specs:\n    tiny (1.0.0)\n\nPLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n  rails (~> 7.0)!\n  tiny\n\nBUNDLED WITH\n   2.5.23\n",
            index(UUID_A)
        );
        let option = format!(
            "source \"https://rubygems.org\"\n\ngem \"rails\", \"~> 7.0\", source: \"{}\"\ngem \"tiny\"\n",
            index(UUID_A)
        );
        let block = format!(
            "source \"https://rubygems.org\"\n\nsource \"{}\" do\n  gem \"rails\", \"7.0.0\"\nend\ngem \"tiny\"\n",
            index(UUID_A)
        );
        for gemfile in [option, block] {
            let p = Project::new();
            p.write("Gemfile", &gemfile);
            p.write("Gemfile.lock", &lock);
            let out = run(&p).await;
            let r = only(&out);
            assert_eq!(
                (r.purl.as_str(), r.uuid.as_str()),
                ("pkg:gem/rails@7.0.0", UUID_A)
            );
            assert!(
                !r.integrity_required,
                "no CHECKSUMS section, no pin to require"
            );
            assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        }
    }

    fn only(out: &Discovery) -> &PatchedRef {
        assert_eq!(out.refs.len(), 1, "{:#?}", out.refs);
        &out.refs[0]
    }

    /// The committed golden fixture (the redirect engine's own output for a
    /// bundler 2.6 CHECKSUMS lock): the patch uuid, not the grant token, and
    /// the patched sha256 as the pin. The upstream `puma` is silent.
    #[tokio::test]
    async fn golden_hosted_fixture_yields_the_patch_uuid_and_its_pin() {
        let p = Project::new();
        p.copy_fixture("redirect/gem/bundler/basic/expected");
        let out = run(&p).await;
        assert_refs(
            &out,
            &[(
                "pkg:gem/rails@7.0.0",
                "77777777-7777-7777-7777-777777777777",
                WiringMode::Hosted,
            )],
        );
        let r = only(&out);
        assert_eq!(r.source_file, std::path::PathBuf::from("Gemfile.lock"));
        assert_eq!(
            r.locked_integrity,
            Some(LockIntegrity::Sha256Hex(SHA_A.to_string()))
        );
        assert!(r.integrity_required);
        assert!(r.lockfile_basis_ok());
        assert!(r
            .url
            .as_deref()
            .unwrap()
            .starts_with("https://patch.socket.dev/patch-registry/gem/"));
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// The fixture's INPUT (pre-redirect) lock wires nothing.
    #[tokio::test]
    async fn registry_only_lock_discovers_nothing() {
        let p = Project::new();
        p.copy_fixture("redirect/gem/bundler/basic/input");
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// `vendor::gem`'s direct-dependency pair edit (bundler 2.5, no
    /// CHECKSUMS): PATH before GEM, bare relative remote, spec block moved
    /// with its dependency sublines, `(= v)!` pin.
    #[tokio::test]
    async fn vendored_path_section_bundler_2_5() {
        let rel = vendored_rel(UUID_A, "rack-3.2.6");
        let lock = format!(
            "PATH\n  remote: {rel}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\n\
             GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\n\
             PLATFORMS\n  arm64-darwin-23\n  ruby\n\n\
             DEPENDENCIES\n  puma\n  rack (= 3.2.6)!\n\nBUNDLED WITH\n   2.5.22\n"
        );
        let p = Project::new();
        p.write(
            "Gemfile",
            manifest(&[
                "gem \"puma\"".to_string(),
                vendored_decl("rack", "3.2.6", &rel),
            ]),
        );
        p.write("Gemfile.lock", lock);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/rack@3.2.6", UUID_A, WiringMode::Vendored)],
        );
        let r = only(&out);
        assert_eq!(r.artifact_rel.as_deref(), Some(rel.as_str()));
        assert_eq!(r.locked_integrity, None);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// `vendor::gem::bazel`'s pair for a Bazel hub: a `GEM` section whose one
    /// remote is the patch's directory as a relative `file:` URL is a
    /// vendored reference to the gem committed under it, pinned by
    /// `CHECKSUMS`, where the manifest gives the gem that source. Any other
    /// spelling of such a remote is none, nor is a platform entry there.
    #[tokio::test]
    async fn a_gem_section_of_the_patch_s_directory_is_a_vendored_archive() {
        let source = format!("file:.socket/vendor/gem/{UUID_A}/");
        let lock = |remote: &str, spec: &str| {
            format!(
                "GEM\n  remote: {remote}\n  specs:\n    {spec}\n\n\
                 GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n\n\
                 PLATFORMS\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (~> 3.2)!\n\n\
                 CHECKSUMS\n  rack (3.2.6) sha256={SHA_A}\n\nBUNDLED WITH\n   2.6.9\n"
            )
        };
        let declared = |source: &str| {
            manifest(&[
                "gem \"puma\"".to_string(),
                format!("gem \"rack\", \"~> 3.2\", source: \"{source}\""),
            ])
        };
        let p = Project::new();
        p.write("Gemfile", declared(&source));
        p.write("Gemfile.lock", lock(&source, "rack (3.2.6)"));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/rack@3.2.6", UUID_A, WiringMode::Vendored)],
        );
        let r = only(&out);
        let archive = vendored_rel(UUID_A, "gems/rack-3.2.6.gem");
        assert_eq!(r.artifact_rel.as_deref(), Some(archive.as_str()));
        let pinned = crate::vendor::lock_inventory::LockIntegrity::Sha256Hex(SHA_A.into());
        assert_eq!(r.locked_integrity, Some(pinned));
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);

        // A manifest that does not give the gem that source, a platform
        // entry, and the directory spelled any other way.
        let other = format!("file:.socket/vendor/gem/{UUID_B}/");
        for (gemfile, lock, code) in [
            (
                declared(&other),
                lock(&source, "rack (3.2.6)"),
                DIAG_REF_UNATTRIBUTABLE,
            ),
            (
                declared(&source),
                lock(&source, "rack (3.2.6-java)"),
                DIAG_REF_INVALID,
            ),
            (
                declared(&source),
                lock(&source.replace("file:", "file:./"), "rack (3.2.6)"),
                DIAG_REF_INVALID,
            ),
            (
                declared(&source),
                lock(source.trim_end_matches('/'), "rack (3.2.6)"),
                DIAG_REF_INVALID,
            ),
        ] {
            let p = Project::new();
            p.write("Gemfile", gemfile);
            p.write("Gemfile.lock", &lock);
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{lock}: {:#?}", out.refs);
            let codes: Vec<&str> = out.diagnostics.iter().map(|d| d.code).collect();
            assert_eq!(codes, [code], "{lock}: {:?}", out.diagnostics);
        }
    }

    /// bundler 2.7 with `lockfile_checksums`: the path gem keeps a BARE
    /// CHECKSUMS entry; the transitive-gem shape leaves an empty GEM specs
    /// stanza behind. `./` and a trailing `/` on the remote are tolerated.
    #[tokio::test]
    async fn vendored_path_section_bundler_2_7_checksums() {
        let rel = vendored_rel(UUID_A, "rack-3.1.8");
        let lock = format!(
            "PATH\n  remote: ./{rel}/\n  specs:\n    rack (3.1.8)\n\n\
             GEM\n  remote: https://rubygems.org/\n  specs:\n\n\
             PLATFORMS\n  aarch64-linux\n  ruby\n\n\
             DEPENDENCIES\n  rack (= 3.1.8)!\n\nCHECKSUMS\n  rack (3.1.8)\n\nBUNDLED WITH\n   2.7.2\n"
        );
        let p = Project::new();
        // The managed block `vendor` appends for a gem the Gemfile did not
        // declare.
        p.write(
            "Gemfile",
            format!(
                "source \"https://rubygems.org\"\n\ngem \"sinatra\"\n\
                 # >>> socket-patch vendor (managed) >>>\n{}\n\
                 # <<< socket-patch vendor (managed) <<<\n",
                vendored_decl("rack", "3.1.8", &rel)
            ),
        );
        p.write("Gemfile.lock", lock);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/rack@3.1.8", UUID_A, WiringMode::Vendored)],
        );
        assert_eq!(only(&out).artifact_rel.as_deref(), Some(rel.as_str()));
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// A gem `vendor::gem` vendored as precompiled platform gems: the one
    /// PATH section holds a spec per platform (each with its dependency
    /// sublines) and CHECKSUMS a bare entry per platform. Together they are
    /// ONE vendored reference of the gem, with or without a CHECKSUMS
    /// section.
    #[tokio::test]
    async fn vendored_platform_gems_are_one_reference() {
        let rel = vendored_rel(UUID_A, "nokogiri-1.18.10");
        let checksums = format!(
            "CHECKSUMS\n  nokogiri (1.18.10-arm64-darwin)\n  nokogiri (1.18.10-x86_64-linux-gnu)\n  \
             racc (1.8.1) sha256={SHA_UP}\n\n"
        );
        for checksums in [checksums.as_str(), ""] {
            let lock = format!(
                "PATH\n  remote: {rel}\n  specs:\n    nokogiri (1.18.10-arm64-darwin)\n      \
                 racc (~> 1.4)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n\n\
                 GEM\n  remote: https://rubygems.org/\n  specs:\n    racc (1.8.1)\n\n\
                 PLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\n\
                 DEPENDENCIES\n  nokogiri (= 1.18.10)!\n\n{checksums}BUNDLED WITH\n  4.0.15\n"
            );
            let p = Project::new();
            p.write(
                "Gemfile",
                manifest(&[vendored_decl("nokogiri", "1.18.10", &rel)]),
            );
            p.write("Gemfile.lock", lock);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:gem/nokogiri@1.18.10", UUID_A, WiringMode::Vendored)],
            );
            let r = only(&out);
            assert_eq!(r.artifact_rel.as_deref(), Some(rel.as_str()));
            assert_eq!(r.locked_integrity, None);
            assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        }
    }

    /// Platform specs under a vendored PATH section keep the section's
    /// other rules: the dir must be the gem's own, and the manifest must
    /// name it. Each failing spec is diagnosed, and none is a reference.
    #[tokio::test]
    async fn vendored_platform_specs_keep_the_leaf_and_manifest_rules() {
        let platform_specs =
            "    nokogiri (1.18.10-arm64-darwin)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n";
        let tail = "GEM\n  remote: https://rubygems.org/\n  specs:\n\nDEPENDENCIES\n  \
                    nokogiri (= 1.18.10)!\n";
        let own = vendored_rel(UUID_A, "nokogiri-1.18.10");
        let other = vendored_rel(UUID_A, "rack-3.2.6");
        for (remote, declared, code) in [
            // Another gem's vendored dir.
            (&other, &other, DIAG_REF_INVALID),
            // The gem's own dir, which the Gemfile does not name.
            (&own, &other, DIAG_REF_UNATTRIBUTABLE),
        ] {
            let p = Project::new();
            p.write(
                "Gemfile",
                manifest(&[vendored_decl("nokogiri", "1.18.10", declared)]),
            );
            p.write(
                "Gemfile.lock",
                format!("PATH\n  remote: {remote}\n  specs:\n{platform_specs}\n{tail}"),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{remote}: {:#?}", out.refs);
            assert_eq!(diag_codes(&out), vec![code; 2], "{:#?}", out.diagnostics);
        }
    }

    /// Several vendored gems (bundler sorts PATH sections by remote), a
    /// hyphenated gem name, a hosted section, and a CRLF checkout — all in
    /// one lock.
    #[tokio::test]
    async fn mixed_hosted_and_vendored_crlf_lock() {
        let lock = format!(
            "PATH\n  remote: {}\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\n\
             PATH\n  remote: {}\n  specs:\n    rack-test (2.1.0)\n      rack (>= 1.3)\n\n\
             GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.2.6)\n\n\
             GEM\n  remote: {}\n  specs:\n    rails (7.0.0)\n\n\
             PLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n  puma (= 6.4.2)!\n  rack-test (= 2.1.0)!\n  rails (= 7.0.0)!\n\n\
             CHECKSUMS\n  puma (6.4.2)\n  rack (3.2.6) sha256={SHA_UP}\n  rack-test (2.1.0)\n  \
             rails (7.0.0) sha256={}\n\nBUNDLED WITH\n   2.6.2\n",
            vendored_rel(UUID_A, "puma-6.4.2"),
            vendored_rel(UUID_B, "rack-test-2.1.0"),
            index(UUID_B),
            SHA_A.to_ascii_uppercase(),
        )
        .replace('\n', "\r\n");
        let p = Project::new();
        p.write(
            "Gemfile",
            manifest(&[
                vendored_decl("puma", "6.4.2", &vendored_rel(UUID_A, "puma-6.4.2")),
                vendored_decl(
                    "rack-test",
                    "2.1.0",
                    &vendored_rel(UUID_B, "rack-test-2.1.0"),
                ),
                "gem \"rack\"".to_string(),
                hosted_decl("rails", UUID_B),
            ])
            .replace('\n', "\r\n"),
        );
        p.write("Gemfile.lock", lock);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:gem/puma@6.4.2", UUID_A, WiringMode::Vendored),
                ("pkg:gem/rack-test@2.1.0", UUID_B, WiringMode::Vendored),
                ("pkg:gem/rails@7.0.0", UUID_B, WiringMode::Hosted),
            ],
        );
        let hosted = out
            .refs
            .iter()
            .find(|r| r.mode == WiringMode::Hosted)
            .unwrap();
        assert_eq!(
            hosted.locked_integrity,
            Some(LockIntegrity::Sha256Hex(SHA_A.to_string())),
            "uppercase hex is normalized"
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// bundler < 2.6 has no CHECKSUMS: after the unfrozen install bundler
    /// writes the Socket GEM section itself with no pin, so the ref may use
    /// the lockfile basis. In the CHECKSUMS era a pin-less Socket spec is not
    /// Socket-written and may not.
    #[tokio::test]
    async fn pin_requirement_follows_the_checksums_era() {
        let pre = format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.0.0)\n\n\
             GEM\n  remote: {}\n  specs:\n    rails (7.0.0)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  puma (= 6.0.0)\n  rails (= 7.0.0)!\n\n\
             BUNDLED WITH\n   2.4.22\n",
            index(UUID_A)
        );
        let gemfile = manifest(&[
            "gem \"puma\", \"6.0.0\"".to_string(),
            hosted_decl("rails", UUID_A),
        ]);
        let p = Project::new();
        p.write("Gemfile", &gemfile);
        p.write("Gemfile.lock", &pre);
        let out = run(&p).await;
        let r = only(&out);
        assert_eq!(r.locked_integrity, None);
        assert!(!r.integrity_required);
        assert!(r.lockfile_basis_ok());

        let era = pre.replace(
            "BUNDLED WITH",
            &format!("CHECKSUMS\n  puma (6.0.0) sha256={SHA_UP}\n  rails (7.0.0)\n\nBUNDLED WITH"),
        );
        let p = Project::new();
        p.write("Gemfile", &gemfile);
        p.write("Gemfile.lock", era);
        let out = run(&p).await;
        let r = only(&out);
        assert_eq!(r.locked_integrity, None);
        assert!(r.integrity_required);
        assert!(!r.lockfile_basis_ok());
    }

    /// #736: bundler loads ONE lock — `gems.locked` when the root holds a
    /// `gems.rb`, else `Gemfile.lock` — so only that lock's wiring is a ref.
    /// A Socket wiring in the twin bundler ignores is diagnosed, never
    /// attested, and its uuid stays recognized (rule 11) so a ledger claim
    /// cannot attest it either.
    #[tokio::test]
    async fn only_the_lock_bundler_loads_is_read() {
        let lock = |uuid: &str| {
            format!(
                "GEM\n  remote: {}\n  specs:\n    rails (7.0.0)\n\nDEPENDENCIES\n  rails (= 7.0.0)!\n",
                index(uuid)
            )
        };
        for (gems_rb, loaded, ignored) in [
            (true, ("gems.locked", UUID_A), ("Gemfile.lock", UUID_B)),
            (false, ("Gemfile.lock", UUID_B), ("gems.locked", UUID_A)),
        ] {
            let p = Project::new();
            // The manifest of the pair bundler loads gives the gem its
            // source; the twin's own manifest is gone.
            if gems_rb {
                p.write("gems.rb", manifest(&[hosted_decl("rails", UUID_A)]));
            } else {
                p.write("Gemfile", manifest(&[hosted_decl("rails", UUID_B)]));
            }
            p.write("gems.locked", lock(UUID_A));
            p.write("Gemfile.lock", lock(UUID_B));
            let out = run(&p).await;
            let r = only(&out);
            assert_eq!(r.source_file, std::path::PathBuf::from(loaded.0));
            assert_eq!(r.uuid, loaded.1);
            assert_eq!(
                diag_codes(&out),
                vec![DIAG_REF_UNATTRIBUTABLE],
                "{:?}",
                out.diagnostics
            );
            let detail = &out.diagnostics[0].detail;
            assert!(
                detail.contains(ignored.0) && detail.contains(loaded.0),
                "{detail}"
            );
            assert_eq!(
                out.hosted_claim("pkg:gem/rails@7.0.0", ignored.1),
                Some(false),
                "the ignored twin's uuid is recognized, so its ledger claim is dead"
            );
        }
    }

    /// #736 repro: the project moved to `gems.rb`; `gems.locked` resolves
    /// the gem from rubygems.org, and a leftover `Gemfile.lock` still holds
    /// the hosted redirect. `bundle install` reads `gems.locked` and
    /// installs the unpatched gem, so nothing may be attested.
    #[tokio::test]
    async fn a_stale_redirected_gemfile_lock_beside_gems_rb_is_not_attested() {
        let p = Project::new();
        p.write(
            "gems.rb",
            "source \"https://rubygems.org\"\ngem \"colorize\"\n",
        );
        p.write(
            "gems.locked",
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    colorize (0.8.1)\n\n\
                 PLATFORMS\n  ruby\n\nDEPENDENCIES\n  colorize (~> 0.8.1)\n\n\
                 CHECKSUMS\n  colorize (0.8.1) sha256={SHA_UP}\n"
            ),
        );
        p.write(
            "Gemfile.lock",
            format!(
                "GEM\n  remote: {}\n  specs:\n    colorize (0.8.1)\n\n\
                 GEM\n  remote: https://rubygems.org/\n  specs:\n\n\
                 PLATFORMS\n  ruby\n\nDEPENDENCIES\n  colorize (= 0.8.1)!\n\n\
                 CHECKSUMS\n  colorize (0.8.1) sha256={SHA_A}\n",
                index(UUID_A)
            ),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
        assert_eq!(
            out.hosted_claim("pkg:gem/colorize@0.8.1", UUID_A),
            Some(false)
        );
    }

    /// `--patch-server-url` deployments count (the e2e mock-server shape).
    #[tokio::test]
    async fn configured_patch_server_origin_is_accepted() {
        let lock = format!(
            "GEM\n  remote: http://127.0.0.1:4545/patch-registry/gem/tok/{UUID_A}/\n  specs:\n    \
             rails (7.0.0)\n\nDEPENDENCIES\n  rails (= 7.0.0)!\n"
        );
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\", source: \
             \"http://127.0.0.1:4545/patch-registry/gem/tok/{UUID_A}/\"\n"
        );
        let without = Project::new();
        without.write("Gemfile", &gemfile);
        without.write("Gemfile.lock", &lock);
        let out = run(&without).await;
        assert!(out.refs.is_empty() && out.diagnostics.is_empty());
        let with = Project::new().with_origin("http://127.0.0.1:4545");
        with.write("Gemfile", &gemfile);
        with.write("Gemfile.lock", &lock);
        assert_refs(
            &run(&with).await,
            &[("pkg:gem/rails@7.0.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// Non-Socket shapes are silent: a uuid-carrying remote on a foreign
    /// host, a placeholder token/uuid on the Socket host, GIT and PLUGIN
    /// sources, and a non-vendor PATH gem.
    #[tokio::test]
    async fn non_socket_sources_are_silent() {
        let lock = format!(
            "GIT\n  remote: https://patch.socket.dev/patch-registry/gem/{TOKEN}/{UUID_A}/\n  \
             revision: abc\n  specs:\n    a (1.0.0)\n\n\
             PATH\n  remote: vendor/local-gem\n  specs:\n    local-gem (0.1.0)\n\n\
             GEM\n  remote: https://evil.example/patch-registry/gem/{TOKEN}/{UUID_A}/\n  specs:\n    \
             b (1.0.0)\n\n\
             GEM\n  remote: https://patch.socket.dev/patch-registry/gem/tok/uuid/\n  specs:\n    \
             c (1.0.0)\n\n\
             DEPENDENCIES\n  a!\n  b\n  c\n  local-gem!\n"
        );
        let p = Project::new();
        p.write("Gemfile.lock", lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// A uuid-SHAPED grant token with no patch-uuid level after it must not
    /// be read as a patch uuid; nor may an index with a query or a URL that
    /// is not a gem patch-registry root.
    #[tokio::test]
    async fn socket_remotes_that_are_not_a_patch_index_are_diagnosed() {
        for remote in [
            format!("https://patch.socket.dev/patch-registry/gem/{TOKEN}/"),
            format!(
                "https://patch.socket.dev/patch/gem/rails/7.0.0/{TOKEN}/{UUID_A}/rails-7.0.0.gem"
            ),
            format!("{}?x=1", index(UUID_A)),
            format!("https://patch.socket.dev/patch-registry/npm/{TOKEN}/{UUID_A}/"),
        ] {
            let p = Project::new();
            p.write(
                "Gemfile.lock",
                format!("GEM\n  remote: {remote}\n  specs:\n    rails (7.0.0)\n\nDEPENDENCIES\n  rails\n"),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{remote}: {:#?}", out.refs);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{remote}");
        }
    }

    /// Socket-wired but unusable specs are DIAGNOSED, never attested.
    #[tokio::test]
    async fn invalid_socket_specs_are_diagnosed() {
        let lock = format!(
            "GEM\n  remote: {}\n  specs:\n    \
             bad name (1.0.0)\n    ../x (1.0.0)\n    .. (1.0.0)\n    weird (abc)\n\n\
             PATH\n  remote: {}\n  specs:\n    rack (3.2.6)\n\n\
             PATH\n  remote: ../.socket/vendor/gem/{UUID_B}/puma-6.4.2\n  specs:\n    puma (6.4.2)\n\n\
             PATH\n  remote: .socket/vendor/gem/{UUID_B}/../../x-1.0.0\n  specs:\n    x (1.0.0)\n\n\
             PATH\n  remote: .socket/vendor/gem/{UUID_B}\n  specs:\n    y (1.0.0)\n\n\
             PATH\n  remote: .socket/vendor/npm/{UUID_B}/z-1.0.0\n  specs:\n    z (1.0.0)\n\n\
             DEPENDENCIES\n  nokogiri\n",
            index(UUID_A),
            vendored_rel(UUID_B, "minimist-1.2.5"),
        );
        let p = Project::new();
        p.write("Gemfile.lock", lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID; 9],
            "{:#?}",
            out.diagnostics
        );
        assert!(out
            .diagnostics
            .iter()
            .all(|d| d.detail.starts_with("Gemfile.lock")));
    }

    /// A lock whose Socket section holds the platform builds of nokogiri
    /// (and the ruby-platform entry when `ruby`), `checksums` under
    /// `CHECKSUMS` when given.
    fn platform_builds_lock(ruby: bool, checksums: Option<&str>) -> String {
        let ruby = if ruby {
            "    nokogiri (1.18.10)\n      racc (~> 1.4)\n"
        } else {
            ""
        };
        let checksums = checksums
            .map(|entries| format!("\nCHECKSUMS\n{entries}  racc (1.8.1) sha256={SHA_UP}\n"))
            .unwrap_or_default();
        format!(
            "GEM\n  remote: {}\n  specs:\n{ruby}    nokogiri (1.18.10-arm64-darwin)\n      racc (~> \
             1.4)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n\nGEM\n  remote: \
             https://rubygems.org/\n  specs:\n    racc (1.8.1)\n\nPLATFORMS\n  arm64-darwin\n  \
             x86_64-linux-gnu\n\nDEPENDENCIES\n  nokogiri (= 1.18.10)!\n{checksums}\nBUNDLED WITH\n  \
             4.0.15\n",
            index(UUID_A)
        )
    }

    /// The hosted rewriter moves every platform build of a precompiled gem
    /// into the patch registry's section. They are ONE hosted pin of the
    /// gem version — one ref, no diagnostic — or the engine would drop the
    /// rewrite as unattributable. The pin is content-pinned only when
    /// `CHECKSUMS` has a sha256 for every build.
    #[tokio::test]
    async fn hosted_platform_builds_are_one_pin() {
        const SHA_B: &str = "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface";
        let arm = format!("  nokogiri (1.18.10-arm64-darwin) sha256={SHA_A}\n");
        let linux = format!("  nokogiri (1.18.10-x86_64-linux-gnu) sha256={SHA_B}\n");
        let plain = format!("  nokogiri (1.18.10) sha256={SHA_B}\n");
        // (ruby entry beside the builds, CHECKSUMS entries, the pin, required)
        let cases: [(bool, Option<String>, Option<&str>, bool); 5] = [
            (false, Some(format!("{arm}{linux}")), Some(SHA_A), true),
            (
                true,
                Some(format!("{plain}{arm}{linux}")),
                Some(SHA_B),
                true,
            ),
            // One build bare: the bytes of that platform are open.
            (
                false,
                Some(format!("{arm}  nokogiri (1.18.10-x86_64-linux-gnu)\n")),
                None,
                true,
            ),
            (false, Some(arm.clone()), None, true),
            // Bundler < 2.6: no CHECKSUMS section, nothing to require.
            (false, None, None, false),
        ];
        for (ruby, checksums, pin, required) in cases {
            let p = Project::new();
            p.write(
                "Gemfile.lock",
                platform_builds_lock(ruby, checksums.as_deref()),
            );
            p.write("Gemfile", manifest(&[hosted_decl("nokogiri", UUID_A)]));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:gem/nokogiri@1.18.10", UUID_A, WiringMode::Hosted)],
            );
            assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
            let r = only(&out);
            assert_eq!(
                r.locked_integrity,
                pin.map(|sha| LockIntegrity::Sha256Hex(sha.to_string())),
                "{checksums:?}"
            );
            assert_eq!(r.integrity_required, required);
            assert_eq!(r.lockfile_basis_ok(), pin.is_some() || !required);
            assert_eq!(
                out.hosted_claim("pkg:gem/nokogiri@1.18.10", UUID_A),
                Some(true)
            );
        }
    }

    /// The rollout's recorded view reads a hosted pin from the manifest's
    /// `source:` option and takes the version from the lock. A gem the lock
    /// names only as platform builds has no ruby-platform spec to take it
    /// from: any build names the version, or the pin is never recorded and
    /// every capped re-scan spends a slot on it again. Builds of two
    /// versions still name none.
    #[tokio::test]
    async fn platform_only_gem_is_a_manifest_source_pin() {
        let gemfile = manifest(&[hosted_decl("nokogiri", UUID_A)]);
        for ruby in [false, true] {
            let lock = platform_builds_lock(ruby, None);
            let pins = manifest_pins(&[("Gemfile", &gemfile), ("Gemfile.lock", &lock)]).await;
            assert_eq!(
                pins,
                [("pkg:gem/nokogiri@1.18.10".to_string(), UUID_A.to_string())],
                "ruby entry beside the builds: {ruby}"
            );
        }
        let two_versions = platform_builds_lock(false, None).replace(
            "nokogiri (1.18.10-x86_64-linux-gnu)",
            "nokogiri (1.18.9-x86_64-linux-gnu)",
        );
        let pins = manifest_pins(&[("Gemfile", &gemfile), ("Gemfile.lock", &two_versions)]).await;
        assert!(pins.is_empty(), "{pins:?}");
    }

    /// A platform build is hosted wiring only in a Socket section of the
    /// gem's own. In a merged section (bundler <= 2.1), where the rewriter
    /// refuses platform builds, it is still diagnosed and never attested.
    #[tokio::test]
    async fn platform_build_in_a_merged_section_is_diagnosed() {
        let p = Project::new();
        p.write(
            "Gemfile.lock",
            merged_lock(&index(UUID_A), "!").replace("vuln-gem (1.0.0)", "vuln-gem (1.0.0-java)"),
        );
        p.write("Gemfile", block_gemfile(&index(UUID_A)));
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
        assert!(
            out.diagnostics[0].detail.contains("platform \"java\""),
            "{:?}",
            out.diagnostics
        );
    }

    /// Ambiguous attributions: a legacy multi-remote GEM section, a patched
    /// gem ALSO locked by the upstream section, and a Socket section with no
    /// specs.
    #[tokio::test]
    async fn ambiguous_socket_sections_are_unattributable() {
        let lock = format!(
            "GEM\n  remote: https://rubygems.org/\n  remote: {}\n  specs:\n    a (1.0.0)\n\n\
             GEM\n  remote: https://gems.example/\n  specs:\n    rails (7.0.0)\n\n\
             GEM\n  remote: {}\n  specs:\n    rails (7.0.0)\n\n\
             GEM\n  remote: {}\n  specs:\n\n\
             DEPENDENCIES\n  a\n  rails\n",
            index(UUID_A),
            index(UUID_B),
            index("22222222-3333-4444-8555-666666666666"),
        );
        let p = Project::new();
        p.write("Gemfile.lock", lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_UNATTRIBUTABLE; 3],
            "{:#?}",
            out.diagnostics
        );
        // Unattributable, but RECOGNIZED: a redirect ledger record for any
        // of these patches is dead, not revived from the remotes' text.
        assert_eq!(out.hosted_claim("pkg:gem/a@1.0.0", UUID_A), Some(false));
        assert_eq!(out.hosted_claim("pkg:gem/rails@7.0.0", UUID_B), Some(false));
    }

    /// The bundler 1.17 / 2.0 / 2.1 lock after the prescribed unfrozen
    /// install over the rewriter's Gemfile source block (byte shape captured
    /// from real bundler 1.17.3 — e2e_redirect_gem_build): ONE merged GEM
    /// section with both remotes.
    fn merged_lock(remote: &str, pin: &str) -> String {
        format!(
            "GEM\n  remote: https://rubygems.org/\n  remote: {remote}\n  specs:\n    \
             tiny-dep (1.0.0)\n    vuln-gem (1.0.0)\n      tiny-dep\n\nPLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n  vuln-gem (= 1.0.0){pin}\n\nBUNDLED WITH\n   1.17.3\n"
        )
    }

    fn block_gemfile(url: &str) -> String {
        format!(
            "source \"https://rubygems.org\"\n\nsource \"{url}\" do\n  gem \"vuln-gem\", \"1.0.0\"\nend\n"
        )
    }

    /// A merged section (bundler <= 2.1) must stay attributable — being
    /// RECOGNIZED, an unattributable one would also kill the redirect
    /// ledger's claim, so a correctly patched bundler 1.17-2.1 project could
    /// not attest its hosted patch at all. The source pin (DEPENDENCIES `!` + the Gemfile block on that remote) attributes
    /// the gem; the upstream spec in the same section stays silent.
    #[tokio::test]
    async fn merged_section_source_pinned_gem_is_hosted() {
        for (lock, manifest) in [("Gemfile.lock", "Gemfile"), ("gems.locked", "gems.rb")] {
            let p = Project::new();
            p.write(lock, merged_lock(&index(UUID_A), "!"));
            p.write(manifest, block_gemfile(&index(UUID_A)));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
            );
            let r = only(&out);
            assert_eq!(r.source_file, std::path::PathBuf::from(lock));
            assert_eq!(r.locked_integrity, None);
            assert!(!r.integrity_required, "pre-2.6 locks never pin");
            assert!(out.diagnostics.is_empty(), "{lock}: {:?}", out.diagnostics);
            assert_eq!(
                out.hosted_claim("pkg:gem/vuln-gem@1.0.0", UUID_A),
                Some(true)
            );
        }
        // The trailing slash is bundler's normalization, not evidence.
        let p = Project::new();
        p.write("Gemfile.lock", merged_lock(&index(UUID_A), "!"));
        p.write(
            "Gemfile",
            block_gemfile(index(UUID_A).trim_end_matches('/')),
        );
        assert_eq!(run(&p).await.refs.len(), 1);
    }

    /// The option form on a merged lock (what the rewriter writes for a
    /// bundler < 2.2 project, and bundler 1.17.2 / 2.1.4 write themselves):
    /// the gem is attributed through the `source:` option on its
    /// declaration, on whatever line of the call it sits, under the same
    /// two-part pin as the block form. An option naming another source, or
    /// a declaration that also sits in a block for another source, is not
    /// attributed.
    #[tokio::test]
    async fn merged_section_source_option_gem_is_hosted() {
        let socket = index(UUID_A);
        let merged = format!(
            "GEM\n  remote: https://rubygems.org/\n  remote: {socket}\n  specs:\n    \
             tiny-dep (1.0.0)\n    vuln-gem (1.0.0)\n      tiny-dep\n\nPLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n  vuln-gem (~> 1.0)!\n\nBUNDLED WITH\n   2.1.4\n"
        );
        for gemfile in [
            format!("source \"https://rubygems.org\"\n\ngem \"vuln-gem\", \"~> 1.0\", source: \"{socket}\" # why\n"),
            format!("source \"https://rubygems.org\"\r\n\r\ngem \"vuln-gem\",\r\n    \"~> 1.0\",\r\n    require: false, source: \"{socket}\"\r\n"),
            format!("source \"https://rubygems.org\"\n\ngroup :test do\n  gem(\"vuln-gem\", \"~> 1.0\", source: \"{socket}\")\nend\n"),
        ] {
            let p = Project::new();
            p.write("Gemfile.lock", &merged);
            p.write("Gemfile", &gemfile);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
            );
            assert!(out.diagnostics.is_empty(), "{gemfile:?}: {:?}", out.diagnostics);
        }
        for gemfile in [
            format!("gem \"vuln-gem\", \"~> 1.0\", source: \"{}\"\n", index(UUID_B)),
            format!("# gem \"vuln-gem\", \"~> 1.0\", source: \"{socket}\"\n"),
            format!(
                "source \"https://gems.example.com\" do\n  gem \"vuln-gem\", source: \"{socket}\"\nend\n"
            ),
        ] {
            let p = Project::new();
            p.write("Gemfile.lock", &merged);
            p.write("Gemfile", &gemfile);
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{gemfile:?}: {:#?}", out.refs);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE], "{gemfile:?}");
        }
    }

    /// #1997: a gem the user declared in their own `source "…" do` block is
    /// redirected by a Socket block NESTED inside it (CRLF or not); bundler
    /// resolves it from the innermost source only, so on a merged lock the
    /// inner block attributes it. Nested the other way round (the Socket
    /// block outside, another source innermost), it is not attributed.
    #[tokio::test]
    async fn merged_section_nested_source_block_is_attributed_innermost() {
        let socket = index(UUID_A);
        let nested = format!(
            "source \"https://rubygems.org\"\n\nsource \"https://rubygems.org\" do\n\
             source \"{socket}\" do\n  gem \"vuln-gem\", \"1.0.0\"\nend\nend\n"
        );
        for gemfile in [nested.clone(), nested.replace('\n', "\r\n")] {
            let p = Project::new();
            p.write("Gemfile.lock", merged_lock(&socket, "!"));
            p.write("Gemfile", &gemfile);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
            );
            assert!(
                out.diagnostics.is_empty(),
                "{gemfile:?}: {:?}",
                out.diagnostics
            );
        }
        let inverted = format!(
            "source \"{socket}\" do\n  source \"https://rubygems.org\" do\n    \
             gem \"vuln-gem\", \"1.0.0\"\n  end\nend\n"
        );
        let p = Project::new();
        p.write("Gemfile.lock", merged_lock(&socket, "!"));
        p.write("Gemfile", &inverted);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
    }

    /// Each half of the source pin is required, and the block must name
    /// THIS remote.
    #[tokio::test]
    async fn merged_section_without_a_full_source_pin_is_unattributable() {
        let other = index(UUID_B);
        let cases: Vec<(&str, String, Option<String>)> = vec![
            (
                "no DEPENDENCIES pin",
                merged_lock(&index(UUID_A), ""),
                Some(block_gemfile(&index(UUID_A))),
            ),
            ("no Gemfile", merged_lock(&index(UUID_A), "!"), None),
            (
                "gem outside the block",
                merged_lock(&index(UUID_A), "!"),
                Some(format!(
                    "source \"{}\" do\nend\ngem \"vuln-gem\", \"1.0.0\"\n",
                    index(UUID_A)
                )),
            ),
            (
                "block on another remote",
                merged_lock(&index(UUID_A), "!"),
                Some(block_gemfile(&other)),
            ),
            (
                "commented-out block",
                merged_lock(&index(UUID_A), "!"),
                Some(
                    block_gemfile(&index(UUID_A))
                        .replace("source \"https://patch", "# source \"https://patch"),
                ),
            ),
        ];
        for (case, lock, gemfile) in cases {
            let p = Project::new();
            p.write("Gemfile.lock", lock);
            if let Some(g) = gemfile {
                p.write("Gemfile", g);
            }
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{case}: {:#?}", out.refs);
            assert_eq!(
                diag_codes(&out),
                vec![DIAG_REF_UNATTRIBUTABLE],
                "{case}: {:#?}",
                out.diagnostics
            );
        }
    }

    /// The bundler 1.17-2.1 lock after the prescribed unfrozen install over
    /// TWO rewritten gems (#1749, shape from real bundler 2.1.4): one merged
    /// GEM section with one Socket remote per patch, both gems pinned.
    fn two_patch_merged_lock(a: &str, b: &str) -> String {
        format!(
            "GEM\n  remote: https://rubygems.org/\n  remote: {a}\n  remote: {b}\n  specs:\n    \
             tiny-dep (1.0.0)\n    vuln-gem (1.0.0)\n      tiny-dep\n\nPLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n  tiny-dep (= 1.0.0)!\n  vuln-gem (= 1.0.0)!\n\nBUNDLED WITH\n   \
             2.1.4\n"
        )
    }

    fn two_block_gemfile(a: &str, b: &str) -> String {
        format!(
            "source \"https://rubygems.org\"\n\nsource \"{a}\" do\n  gem \"vuln-gem\", \"1.0.0\"\n\
             end\n\nsource \"{b}\" do\n  gem \"tiny-dep\", \"1.0.0\"\nend\n"
        )
    }

    /// #1749: a merged section with one Socket remote PER hosted gem
    /// attributes each gem to its own remote, so `vex` and the re-scan see
    /// both patches instead of giving up on the whole section.
    #[tokio::test]
    async fn merged_section_attributes_each_socket_remote() {
        let uuid_c = "80000000-0000-4000-8000-000000000000";
        let p = Project::new();
        p.write(
            "Gemfile.lock",
            two_patch_merged_lock(&index(UUID_A), &index(uuid_c)),
        );
        p.write("Gemfile", two_block_gemfile(&index(UUID_A), &index(uuid_c)));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:gem/tiny-dep@1.0.0", uuid_c, WiringMode::Hosted),
                ("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted),
            ],
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        for r in &out.refs {
            let want = if r.uuid == UUID_A {
                index(UUID_A)
            } else {
                index(uuid_c)
            };
            assert_eq!(r.url.as_deref(), Some(want.as_str()), "{r:?}");
        }
        assert_eq!(
            out.hosted_claim("pkg:gem/vuln-gem@1.0.0", UUID_A),
            Some(true)
        );
        assert_eq!(
            out.hosted_claim("pkg:gem/tiny-dep@1.0.0", uuid_c),
            Some(true)
        );
        // Neither gem is attributed to the other's remote.
        assert_eq!(
            out.hosted_claim("pkg:gem/vuln-gem@1.0.0", uuid_c),
            Some(false)
        );
    }

    /// #2955: a merged lock leaves it to the manifest which gem a patch
    /// source serves. Once the manifest names the sources no more (the
    /// unwind of a project whose manifest this one loads took them out),
    /// the lock's two patch sources are tied to no gem and the inventory
    /// calls them contested. The pins read before that unwind stay the
    /// project's pins while the lock names them, and only then.
    #[tokio::test]
    async fn earlier_pins_of_a_merged_section_are_kept_while_the_lock_names_them() {
        use crate::patch::redirect::upstream::HostedInventory;
        let uuid_c = "80000000-0000-4000-8000-000000000000";
        let lock = two_patch_merged_lock(&index(UUID_A), &index(uuid_c));
        let p = Project::new();
        p.write("Gemfile.lock", &lock);
        p.write("Gemfile", two_block_gemfile(&index(UUID_A), &index(uuid_c)));
        let earlier = run(&p).await.refs;
        assert_eq!(earlier.len(), 2, "{earlier:#?}");

        // The sources are gone from the manifest; the lock is as it was.
        p.write("Gemfile", manifest(&["gem \"vuln-gem\"".to_string()]));
        let unwound = run(&p).await;
        assert!(unwound.refs.is_empty() && unwound.shadowed.is_empty());
        let contested = HostedInventory::of(&unwound);
        assert!(contested.pins.is_empty(), "{:#?}", contested.pins);
        assert!(contested.contested_refusal().is_some());

        let mut kept = unwound.clone();
        kept.keep_earlier_gem_pins(&earlier);
        assert!(kept.refs.is_empty(), "never attested: {:#?}", kept.refs);
        assert_eq!(kept.shadowed, earlier);
        let inventory = HostedInventory::of(&kept);
        let pins: Vec<(&str, &str)> = inventory
            .pins
            .iter()
            .map(|pin| (pin.purl.as_str(), pin.uuid.as_str()))
            .collect();
        assert_eq!(
            pins,
            [
                ("pkg:gem/tiny-dep@1.0.0", uuid_c),
                ("pkg:gem/vuln-gem@1.0.0", UUID_A)
            ]
        );
        // The grant token both URLs carry is no wiring of its own.
        assert_eq!(inventory.contested_refusal(), None);
        // Asked twice, kept once.
        kept.keep_earlier_gem_pins(&earlier);
        assert_eq!(kept.shadowed, earlier);

        // Only a hosted gem pin, and only from the file that names it.
        let mut others = earlier.clone();
        others[0].purl = "pkg:npm/tiny-dep@1.0.0".to_string();
        others[1].source_file = "gems.locked".into();
        let mut untouched = unwound.clone();
        untouched.keep_earlier_gem_pins(&others);
        assert!(untouched.shadowed.is_empty(), "{:#?}", untouched.shadowed);

        // One source left the lock too (`bundle install` ran for it): its
        // pin is gone, the other one is kept.
        let dropped = format!("  remote: {}\n", index(uuid_c));
        p.write("Gemfile.lock", lock.replace(&dropped, ""));
        let mut partly = run(&p).await;
        partly.keep_earlier_gem_pins(&earlier);
        assert_eq!(partly.shadowed.len(), 1, "{:#?}", partly.shadowed);
        assert_eq!(partly.shadowed[0].uuid, UUID_A);

        // A pin the manifest still explains is read as before, not kept
        // a second time.
        p.write("Gemfile.lock", &lock);
        p.write("Gemfile", two_block_gemfile(&index(UUID_A), &index(uuid_c)));
        let mut wired = run(&p).await;
        wired.keep_earlier_gem_pins(&earlier);
        assert_eq!(wired.refs, earlier);
        assert!(wired.shadowed.is_empty(), "{:#?}", wired.shadowed);
    }

    /// A Socket remote no gem is source-pinned to is diagnosed on its own;
    /// it no longer hides the other Socket remote's pinned gem. A gem
    /// declared in blocks for BOTH Socket remotes is attributed to neither.
    #[tokio::test]
    async fn merged_section_unpinned_socket_remote_is_diagnosed_alone() {
        let lock = two_patch_merged_lock(&index(UUID_A), &index(UUID_B))
            .replace("  tiny-dep (= 1.0.0)!\n", "  tiny-dep (= 1.0.0)\n");
        let p = Project::new();
        p.write("Gemfile.lock", &lock);
        p.write("Gemfile", block_gemfile(&index(UUID_A)));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
        );
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_UNATTRIBUTABLE],
            "{:?}",
            out.diagnostics
        );
        assert!(
            out.diagnostics[0].detail.contains(UUID_B),
            "{:?}",
            out.diagnostics
        );

        let both = format!(
            "{}source \"{}\" do\n  gem \"vuln-gem\", \"1.0.0\"\nend\n",
            block_gemfile(&index(UUID_A)),
            index(UUID_B)
        );
        let p = Project::new();
        p.write("Gemfile.lock", &lock);
        p.write("Gemfile", both);
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_UNATTRIBUTABLE; 2],
            "{:?}",
            out.diagnostics
        );
        for uuid in [UUID_A, UUID_B] {
            assert_eq!(
                out.diagnostics
                    .iter()
                    .filter(|d| d.detail.contains(uuid))
                    .count(),
                1,
                "{uuid}: {:?}",
                out.diagnostics
            );
        }

        // A Socket remote that is not a patch-registry index is an invalid
        // ref, as in a single-remote section; the other remote still pins.
        let bad = format!("{}?x=1", index(UUID_B));
        let p = Project::new();
        p.write("Gemfile.lock", two_patch_merged_lock(&index(UUID_A), &bad));
        p.write("Gemfile", block_gemfile(&index(UUID_A)));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
        );
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID],
            "{:?}",
            out.diagnostics
        );

        // A gem pinned to a Socket remote but not locked in its merged
        // section yields no ref, and says so.
        let lock = two_patch_merged_lock(&index(UUID_A), &index(UUID_B))
            .replace("    tiny-dep (1.0.0)\n", "")
            .replace("      tiny-dep\n", "");
        let p = Project::new();
        p.write("Gemfile.lock", lock);
        p.write("Gemfile", two_block_gemfile(&index(UUID_A), &index(UUID_B)));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
        );
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_UNATTRIBUTABLE],
            "{:?}",
            out.diagnostics
        );
        assert!(
            out.diagnostics[0].detail.contains(UUID_B)
                && out.diagnostics[0].detail.contains("tiny-dep"),
            "{:?}",
            out.diagnostics
        );
    }

    /// The Gemfile is read only to cross-check a merged Socket section, so a
    /// Gemfile-only wiring (the pre-2.6 mixed pair, lock not merged) is never
    /// recognized: it stays a ledger-fallback decision, not a discovery
    /// verdict.
    #[tokio::test]
    async fn gemfile_only_wiring_is_not_recognized() {
        let p = Project::new();
        p.write(
            "Gemfile.lock",
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    vuln-gem (1.0.0)\n\n\
             DEPENDENCIES\n  vuln-gem (= 1.0.0)\n",
        );
        p.write("Gemfile", block_gemfile(&index(UUID_A)));
        let out = run(&p).await;
        assert!(
            out.refs.is_empty() && out.diagnostics.is_empty(),
            "{out:#?}"
        );
        assert_eq!(out.hosted_claim("pkg:gem/vuln-gem@1.0.0", UUID_A), None);
    }

    /// The Gemfile cross-check reads text, not Ruby: a Socket `source … do`
    /// block inside a `=begin` / `=end` comment declares nothing, and a gem
    /// the manifest declares in a Socket block AND a block for another
    /// source is ambiguous — neither may attribute the merged section's spec
    /// to the Socket patch.
    #[tokio::test]
    async fn merged_section_ignores_block_comments_and_ambiguous_declarations() {
        let socket = index(UUID_A);
        let evil = "https://gems.evil.example";
        let three_remotes = merged_lock(&socket, "!")
            .replace("  specs:\n", &format!("  remote: {evil}/\n  specs:\n"));
        let socket_block = format!("source \"{socket}\" do\n  gem \"vuln-gem\", \"1.0.0\"\nend\n");
        let evil_block = format!("source \"{evil}\" do\n  gem \"vuln-gem\"\nend\n");
        for gemfile in [
            format!("source \"https://rubygems.org\"\n=begin\n{socket_block}=end\n{evil_block}"),
            format!("source \"https://rubygems.org\"\n{socket_block}{evil_block}"),
        ] {
            let p = Project::new();
            p.write("Gemfile.lock", &three_remotes);
            p.write("Gemfile", &gemfile);
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(
                diag_codes(&out),
                vec![DIAG_REF_UNATTRIBUTABLE],
                "{gemfile}\n{:?}",
                out.diagnostics
            );
            assert_eq!(
                out.hosted_claim("pkg:gem/vuln-gem@1.0.0", UUID_A),
                Some(false)
            );
        }
    }

    /// A non-`gem` line inside the Socket `source … do` block (a blank line,
    /// an assignment) is skipped, and a malformed `CHECKSUMS` entry (text
    /// after the `)`, an empty version) pins nothing — so the CHECKSUMS-era
    /// hosted ref carries no locked integrity.
    #[tokio::test]
    async fn merged_section_skips_non_gem_block_lines_and_malformed_checksums() {
        let sha = "a".repeat(64);
        let lock = merged_lock(&index(UUID_A), "!").replace(
            "BUNDLED WITH",
            &format!(
                "CHECKSUMS\n  vuln-gem (1.0.0)x sha256={sha}\n  tiny-dep () sha256={sha}\n\n\
                 BUNDLED WITH"
            ),
        );
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\nsource \"{}\" do\n\n  ruby_version = \"3\"\n  \
             gem \"vuln-gem\", \"1.0.0\"\nend\n",
            index(UUID_A)
        );
        let p = Project::new();
        p.write("Gemfile.lock", lock);
        p.write("Gemfile", gemfile);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
        );
        let r = only(&out);
        assert_eq!(r.locked_integrity, None);
        assert!(r.integrity_required, "the lock has a CHECKSUMS section");
    }

    #[test]
    fn source_block_grammar() {
        let got = super::parse_source_blocks(
            "source 'https://rubygems.org'\n\
             gem 'rake'\n\
             source \"https://a.example/\" do # patched\n\
             \tgem \"one\", \"1.0\"\n\
             \tgem('two', '2.0')\n\
             \tgemspec\n\
             \t# gem \"commented\"\n\
             end\n\
             source('https://b.example/') do\n  gem 'three'\nend # b\n\
             source \"https://c.example/\" do |s|\n  gem 'nope'\nend\n\
             =begin\n\
             source \"https://d.example/\" do\n  gem 'ghost'\nend\n\
             =end\n\
             =beginning is not a marker\n\
             gem 'after'\n\
             source 'https://outer.example/' do\n\
             \x20 gem 'outer-1'\n\
             \x20 source 'https://inner.example/' do # nested\n\
             \x20   gem 'inner'\n\
             \x20 end\n\
             \x20 gem 'outer-2'\n\
             end\n\
             end\n\
             gem 'top'\n",
        );
        let got: Vec<(&str, &str)> = got.iter().map(|(u, g)| (u.as_str(), g.as_str())).collect();
        assert_eq!(
            got,
            [
                ("https://a.example/", "one"),
                ("https://a.example/", "two"),
                ("https://b.example/", "three"),
                ("https://outer.example/", "outer-1"),
                ("https://inner.example/", "inner"),
                ("https://outer.example/", "outer-2"),
            ]
        );
    }

    #[tokio::test]
    async fn malformed_locks_are_diagnosed_not_fatal() {
        for text in [
            "not a lockfile at all\n".to_string(),
            "  remote: https://rubygems.org/\nGEM\n".to_string(),
            format!(
                "<<<<<<< HEAD\nGEM\n  remote: {}\n  specs:\n    rails (7.0.0)\n=======\n>>>>>>> x\n",
                index(UUID_A)
            ),
        ] {
            let p = Project::new();
            p.write("Gemfile.lock", &text);
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{text:?}: {:#?}", out.refs);
            assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE], "{text:?}");
        }
        // Empty lock and non-UTF-8 bytes: fail soft too.
        let p = Project::new();
        p.write("Gemfile.lock", "");
        assert_eq!(diag_codes(&run(&p).await), vec![DIAG_LOCKFILE_UNPARSEABLE]);
        let p = Project::new();
        p.write("gems.rb", "");
        p.write("gems.locked", [0xff, 0xfe, 0x00, b'G']);
        let out = run(&p).await;
        assert!(out.refs.is_empty());
        assert_eq!(out.diagnostics.len(), 1, "{:?}", out.diagnostics);
    }

    /// A FIFO squatting the lock name fails fast instead of wedging.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_is_unreadable_not_a_hang() {
        let p = Project::new();
        let path = p.root().join("Gemfile.lock");
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: plain mkfifo(3) on a NUL-terminated path we own.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let out = tokio::time::timeout(std::time::Duration::from_secs(10), run(&p))
            .await
            .expect("discovery must not block on a FIFO");
        assert!(out.refs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNREADABLE]);
    }

    // ── the manifest decides the source ──────────────────────────────

    /// A bundler >= 2.2 lock resolving `rack` 2.2.3 from Socket patch A's
    /// registry, `sinatra` (which depends on it) from rubygems.org.
    fn hosted_rack_lock(dependencies: &str) -> String {
        format!(
            "GEM\n  remote: {}\n  specs:\n    rack (2.2.3)\n\nGEM\n  remote: \
             https://rubygems.org/\n  specs:\n    sinatra (2.1.0)\n      rack (~> 2.2)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n{dependencies}\nBUNDLED WITH\n   2.5.23\n",
            index(UUID_A)
        )
    }

    /// The lock `vendor` leaves for the copy of `rack` 2.2.3 of patch A.
    fn vendored_rack_lock(dependencies: &str) -> String {
        format!(
            "PATH\n  remote: {}\n  specs:\n    rack (2.2.3)\n\nGEM\n  remote: \
             https://rubygems.org/\n  specs:\n    sinatra (2.1.0)\n      rack (~> 2.2)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n{dependencies}\nBUNDLED WITH\n   2.5.23\n",
            vendored_rel(UUID_A, "rack-2.2.3")
        )
    }

    /// Asserts `out` wires nothing, says the manifest is why, and leaves a
    /// ledger claim for the patch dead.
    fn assert_manifest_withholds(out: &Discovery, what: &str) {
        assert!(out.refs.is_empty(), "{what}: {:#?}", out.refs);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                    && d.file == std::path::Path::new("Gemfile.lock")
                    && d.detail.contains("rack 2.2.3")
                    && d.detail.contains("Gemfile")
                    && d.detail.contains("not attested")),
            "{what}: {:#?}",
            out.diagnostics
        );
    }

    /// The lock's Socket section alone is no wiring: bundler takes a gem
    /// from the source its Gemfile declaration names. On bundler 4.0.15 and
    /// 2.5.23, each of these pairs fails a frozen install (exit 16) and an
    /// unfrozen one rewrites the lock to the upstream one and installs the
    /// upstream gem.
    #[tokio::test]
    async fn a_hosted_section_the_manifest_does_not_name_is_not_a_ref() {
        let socket = index(UUID_A);
        let direct = "  rack (= 2.2.3)!\n  sinatra\n";
        let cases: Vec<(&str, Option<String>, &str)> = vec![
            (
                "the Gemfile was reverted, the lock was not",
                Some(manifest(&[
                    "gem \"rack\", \"2.2.3\"".into(),
                    "gem \"sinatra\"".into(),
                ])),
                direct,
            ),
            (
                "reverted, and the lock entry lost its `!` too",
                Some(manifest(&[
                    "gem \"rack\", \"2.2.3\"".into(),
                    "gem \"sinatra\"".into(),
                ])),
                "  rack (= 2.2.3)\n  sinatra\n",
            ),
            (
                "only another gem depends on it, and nothing declares it",
                Some(manifest(&["gem \"sinatra\"".into()])),
                "  sinatra\n",
            ),
            ("no Gemfile beside the lock", None, direct),
            (
                "the Gemfile gives it another source",
                Some(manifest(&[
                    "gem \"rack\", \"2.2.3\", source: \"https://gems.corp.example/\"".into(),
                ])),
                direct,
            ),
            (
                "another patch's registry",
                Some(manifest(&[hosted_decl("rack", UUID_B)])),
                direct,
            ),
            (
                "a `path:` beside the option, which bundler prefers",
                Some(manifest(&[format!(
                    "gem \"rack\", source: \"{socket}\", path: \"../rack\""
                )])),
                direct,
            ),
            (
                "a second declaration without the source",
                Some(manifest(&[
                    hosted_decl("rack", UUID_A),
                    "gem \"rack\", \"2.2.3\", group: :test".into(),
                ])),
                direct,
            ),
            (
                "the option is commented out",
                Some(manifest(&[format!(
                    "gem \"rack\", \"2.2.3\" # , source: \"{socket}\""
                )])),
                direct,
            ),
            (
                "the source is not a plain string",
                Some(manifest(&["gem \"rack\", source: SOCKET_INDEX".into()])),
                direct,
            ),
            (
                "the declaration sits in another source's block",
                Some(format!(
                    "source \"https://rubygems.org\"\n\nsource \"https://gems.corp.example/\" do\n  \
                     gem \"rack\", \"2.2.3\"\nend\n"
                )),
                direct,
            ),
        ];
        for (what, gemfile, dependencies) in cases {
            let p = Project::new();
            if let Some(gemfile) = gemfile {
                p.write("Gemfile", gemfile);
            }
            p.write("Gemfile.lock", hosted_rack_lock(dependencies));
            let out = run(&p).await;
            assert_manifest_withholds(&out, what);
            assert_eq!(
                out.hosted_claim("pkg:gem/rack@2.2.3", UUID_A),
                Some(false),
                "{what}"
            );
            // Still the lock's pin: `rollback` / `remove` unwind it.
            assert_eq!(
                out.shadowed
                    .iter()
                    .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.mode))
                    .collect::<Vec<_>>(),
                [("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)],
                "{what}"
            );
        }
    }

    /// Every way the writers (and a user's own formatting of their line)
    /// give the gem the Socket source keeps the ref.
    #[tokio::test]
    async fn a_hosted_section_the_manifest_names_is_a_ref() {
        let socket = index(UUID_A);
        let direct = "  rack (~> 2.2)!\n  sinatra\n";
        let head = "source \"https://rubygems.org\"\n\ngem \"sinatra\"\n";
        let forms = [
            format!("gem \"rack\", \"~> 2.2\", source: \"{socket}\""),
            format!("gem 'rack', '~> 2.2', source: '{socket}'"),
            format!("gem(\"rack\", \"~> 2.2\", source: \"{socket}\")"),
            format!("gem \"rack\", \"~> 2.2\", :source => \"{socket}\""),
            format!(
                "gem \"rack\",\n    \"~> 2.2\",\n    require: false,\n    source: \"{socket}\""
            ),
            format!("gem \"rack\", \"~> 2.2\", source: \"{socket}\" if RUBY_VERSION >= \"3\""),
            format!("gem \"rack\", \"~> 2.2\", source: \"{socket}\"  # web server interface"),
            format!("group :web do\n  gem \"rack\", \"~> 2.2\", source: \"{socket}\"\nend"),
            // The same remote without its trailing slash.
            format!(
                "gem \"rack\", \"~> 2.2\", source: \"{}\"",
                socket.trim_end_matches('/')
            ),
            // The line hosted scan adds for a gem the manifest did not declare.
            crate::formats::gem::declarations::added_line("rack", "2.2.3", &socket),
            // The block socket-patch 5.0 / 5.1 wrote, also inside the
            // user's own source block (#1997).
            format!("source \"{socket}\" do\n  gem \"rack\", \"2.2.3\"\nend"),
            format!(
                "source \"https://gems.corp.example/\" do\n  source \"{socket}\" do\n    \
                 gem \"rack\", \"2.2.3\"\n  end\nend"
            ),
        ];
        for form in forms {
            for crlf in [false, true] {
                let gemfile = format!("{head}{form}\n");
                let gemfile = if crlf {
                    gemfile.replace('\n', "\r\n")
                } else {
                    gemfile
                };
                let p = Project::new();
                p.write("Gemfile", &gemfile);
                p.write("Gemfile.lock", hosted_rack_lock(direct));
                let out = run(&p).await;
                assert_refs(&out, &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)]);
                assert!(out.diagnostics.is_empty(), "{form}: {:#?}", out.diagnostics);
            }
        }

        // The `gems.rb` / `gems.locked` pair reads its own manifest.
        let p = Project::new();
        p.write(
            "gems.rb",
            format!("{head}{}\n", hosted_decl("rack", UUID_A)),
        );
        p.write("gems.locked", hosted_rack_lock(direct));
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)]);
    }

    /// The files a case writes beside its lock: `(root-relative path, text)`.
    type Files = Vec<(&'static str, String)>;

    /// The root manifest a nested project's Gemfile loads, as the hosted
    /// scan of the root project leaves it: `sinatra` with the option on
    /// the user's declaration, and the line the scan adds for `rack`,
    /// which only `sinatra` depends on.
    fn loaded_root_gemfile() -> String {
        format!(
            "source \"https://rubygems.org\"\n\ngem \"sinatra\"\n{}\n",
            crate::formats::gem::declarations::added_line("rack", "2.2.3", &index(UUID_A))
        )
    }

    /// A manifest that a Gemfile loads with a literal `eval_gemfile` is
    /// part of that Gemfile: bundler evaluates it in the same DSL, so the
    /// source the loaded manifest gives a gem is the one the nested
    /// project's declaration names (#2908). Bundler 4.1.2 and 2.6.9: a
    /// frozen install of such a nested project passes and loads the
    /// patched gem.
    #[tokio::test]
    async fn a_hosted_section_a_loaded_manifest_names_is_a_ref() {
        let direct = "  rack (= 2.2.3)!\n  sinatra\n  tilt\n";
        // (what, the nested manifest, the files beside or above it)
        let root = loaded_root_gemfile();
        let cases: Vec<(&str, &str, Files)> = vec![
            (
                "the root Gemfile, loaded directly",
                "eval_gemfile '../../Gemfile'\n\ngem 'tilt'\n",
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "a parenthesized call, with double quotes",
                "eval_gemfile(\"../../Gemfile\")\n\ngem 'tilt'\n",
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "through a file that loads the root one from its own directory",
                "eval_gemfile '../Gemfile.common'\n\ngem 'tilt'\n",
                vec![
                    ("../Gemfile.common", "eval_gemfile '../Gemfile'\n".into()),
                    ("../../Gemfile", root.clone()),
                ],
            ),
            (
                "a call inside a group block",
                "group :web do\n  eval_gemfile '../../Gemfile'\nend\n\ngem 'tilt'\n",
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "a shared file inside the project",
                "eval_gemfile 'gems/shared.rb'\n\ngem 'tilt'\n",
                vec![("gems/shared.rb", root.clone())],
            ),
        ];
        for (what, nested, files) in cases {
            for crlf in [false, true] {
                let eol = |text: &str| {
                    if crlf {
                        text.replace('\n', "\r\n")
                    } else {
                        text.to_string()
                    }
                };
                for (gemfile, lock) in [("Gemfile", "Gemfile.lock"), ("gems.rb", "gems.locked")] {
                    let p = Project::nested("services/api");
                    p.write(gemfile, eol(nested));
                    for (rel, text) in &files {
                        p.write(rel, eol(text));
                    }
                    p.write(lock, eol(&hosted_rack_lock(direct)));
                    let out = run(&p).await;
                    assert_refs(&out, &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)]);
                    assert!(
                        out.diagnostics.is_empty(),
                        "{what} ({gemfile}, crlf {crlf}): {:#?}",
                        out.diagnostics
                    );
                }
            }
        }
    }

    /// Two manifests that load each other, and a chain longer than the
    /// bound: bundler never returns from the first, and the read does,
    /// each file read once.
    #[tokio::test]
    async fn loaded_manifests_are_read_once_and_bounded() {
        let direct = "  rack (= 2.2.3)!\n  sinatra\n  tilt\n";
        let p = Project::nested("services/api");
        p.write("Gemfile", "eval_gemfile '../../Gemfile'\n\ngem 'tilt'\n");
        p.write(
            "../../Gemfile",
            format!(
                "{}eval_gemfile 'services/api/Gemfile'\n",
                loaded_root_gemfile()
            ),
        );
        p.write("Gemfile.lock", hosted_rack_lock(direct));
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)]);

        // The declaration is at the end of a chain past the bound: it is
        // not reached, and the gem is withheld, not attested on a guess.
        let p = Project::new();
        p.write("Gemfile", "eval_gemfile 'g0.rb'\n\ngem 'tilt'\n");
        for i in 0..40 {
            p.write(
                &format!("g{i}.rb"),
                format!("eval_gemfile 'g{}.rb'\n", i + 1),
            );
        }
        p.write("g40.rb", loaded_root_gemfile());
        p.write("Gemfile.lock", hosted_rack_lock(direct));
        let out = run(&p).await;
        assert_manifest_withholds(&out, "a chain past the bound");
    }

    /// A loaded manifest is read for what it says, never taken on trust:
    /// every declaration bundler sees has to give the gem the lock's
    /// source, wherever it is written.
    #[tokio::test]
    async fn a_hosted_section_no_loaded_manifest_names_is_not_a_ref() {
        let direct = "  rack (= 2.2.3)!\n  sinatra\n  tilt\n";
        let root = loaded_root_gemfile();
        let load = "eval_gemfile '../../Gemfile'\n\ngem 'tilt'\n";
        let cases: Vec<(&str, String, Files)> = vec![
            (
                "the loaded manifest declares it with no source",
                load.into(),
                vec![(
                    "../../Gemfile",
                    manifest(&["gem \"sinatra\"".into(), "gem \"rack\", \"2.2.3\"".into()]),
                )],
            ),
            (
                "the loaded manifest does not declare it",
                load.into(),
                vec![("../../Gemfile", manifest(&["gem \"sinatra\"".into()]))],
            ),
            (
                "the loaded manifest gives it another patch's registry",
                load.into(),
                vec![("../../Gemfile", manifest(&[hosted_decl("rack", UUID_B)]))],
            ),
            (
                "the nested manifest declares it with no source",
                format!("{load}gem 'rack', '2.2.3'\n"),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call is under a modifier",
                "eval_gemfile '../../Gemfile' if ENV['MONO']\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call is inside a conditional",
                "if ENV['MONO']\n  eval_gemfile '../../Gemfile'\nend\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call is the right side of a condition",
                "ENV['MONO'] && eval_gemfile('../../Gemfile')\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call is one branch of a ternary",
                "ENV['A'] ? eval_gemfile('a.rb') : eval_gemfile('../../Gemfile')\n\ngem 'tilt'\n"
                    .into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the condition is on the line before",
                "ENV['MONO'] &&\n  eval_gemfile('../../Gemfile')\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call is inside a parenthesis the line before opened",
                "ENV['MONO'] and (\n  eval_gemfile('../../Gemfile')\n)\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call is two lines into an open parenthesis",
                "x = (ENV['MONO'] and\n  true and\n  true\n  eval_gemfile('../../Gemfile')\n)\n"
                    .into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "a loaded manifest above the project names a lock, another declares the gem",
                load.into(),
                vec![
                    (
                        "../../Gemfile",
                        "lockfile \"custom.lock\"\neval_gemfile \"gems/web.rb\"\n".into(),
                    ),
                    ("../../gems/web.rb", root.clone()),
                ],
            ),
            (
                "the loaded manifest above the project names a lock",
                load.into(),
                vec![("../../Gemfile", format!("lockfile \"custom.lock\"\n{root}"))],
            ),
            (
                "a second loaded manifest declares it with no source",
                format!("{load}eval_gemfile 'more.rb'\n"),
                vec![
                    ("../../Gemfile", root.clone()),
                    ("more.rb", "gem 'rack'\n".into()),
                ],
            ),
            ("the loaded manifest is not there", load.into(), vec![]),
            (
                "the call is commented out",
                "# eval_gemfile '../../Gemfile'\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the path is computed",
                "eval_gemfile File.expand_path('../../Gemfile', __dir__)\n\ngem 'tilt'\n".into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the call sits in a block that gives its gems another source",
                "source \"https://gems.corp.example/\" do\n  eval_gemfile '../../Gemfile'\nend\n\n\
                 gem 'tilt'\n"
                    .into(),
                vec![("../../Gemfile", root.clone())],
            ),
            (
                "the loaded manifest is above the repository",
                "eval_gemfile '../../../Gemfile'\n\ngem 'tilt'\n".into(),
                vec![("../../../Gemfile", root.clone())],
            ),
        ];
        for (what, nested, files) in cases {
            // One directory deeper, so `../../../Gemfile` stays inside the
            // throwaway directory while it is outside the repository.
            let p = Project::nested("repo/services/api");
            std::fs::create_dir_all(p.root().join("../../.git")).unwrap();
            p.write("Gemfile", nested);
            for (rel, text) in &files {
                p.write(rel, text);
            }
            p.write("Gemfile.lock", hosted_rack_lock(direct));
            let out = run(&p).await;
            assert_manifest_withholds(&out, what);
            assert_eq!(
                out.shadowed
                    .iter()
                    .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.mode))
                    .collect::<Vec<_>>(),
                [("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)],
                "{what}"
            );
        }
    }

    /// The loaded manifests only add a confirmation: a gem the manifest
    /// beside the lock declares is decided by those declarations alone,
    /// as it was before loaded manifests were read. So the states the
    /// nested scan and the vendored run name a way out of (a line or a
    /// managed block of an earlier run in the nested Gemfile, beside the
    /// root project's) keep their refs for `rollback` and `vendor --check`.
    #[tokio::test]
    async fn a_gem_the_manifest_declares_is_not_asked_of_loaded_manifests() {
        let direct = "  rack (= 2.2.3)!\n  sinatra\n  tilt\n";
        let load = "eval_gemfile '../../Gemfile'\n";
        // Hosted: the nested line names the lock's source, the root's
        // names another patch (a rotated or newer one), or none.
        for theirs in [
            hosted_decl("rack", UUID_B),
            "gem \"rack\", \"2.2.3\"".to_string(),
        ] {
            let p = Project::nested("services/api");
            p.write(
                "Gemfile",
                format!("{load}{}\n", hosted_decl("rack", UUID_A)),
            );
            p.write(
                "../../Gemfile",
                manifest(&["gem \"sinatra\"".into(), theirs.clone()]),
            );
            p.write("Gemfile.lock", hosted_rack_lock(direct));
            let out = run(&p).await;
            assert_refs(&out, &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Hosted)]);
            assert!(
                out.diagnostics.is_empty(),
                "{theirs}: {:#?}",
                out.diagnostics
            );
        }
        // Vendored: both manifests hold a managed block with the same
        // `path:` text, each read against its own directory.
        let rel = vendored_rel(UUID_A, "rack-2.2.3");
        let block = vendored_decl("rack", "2.2.3", &rel);
        let p = Project::nested("services/api");
        p.write("Gemfile", format!("{load}{block}\n"));
        p.write(
            "../../Gemfile",
            manifest(&["gem \"sinatra\"".into(), block.clone()]),
        );
        p.write("Gemfile.lock", vendored_rack_lock(direct));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Vendored)],
        );
    }

    /// A merged section (bundler <= 2.1) of a nested lock is attributed
    /// through the source the loaded manifest gives the gem, as through
    /// the manifest's own.
    #[tokio::test]
    async fn merged_section_is_attributed_through_a_loaded_manifest() {
        let load = "eval_gemfile '../../Gemfile'\n";
        let decl = format!(
            "source \"https://rubygems.org\"\n\ngem \"vuln-gem\", \"1.0.0\", source: \"{}\"\n",
            index(UUID_A)
        );
        for root in [decl, block_gemfile(&index(UUID_A))] {
            let p = Project::nested("services/api");
            p.write("Gemfile", load);
            p.write("../../Gemfile", &root);
            p.write("Gemfile.lock", merged_lock(&index(UUID_A), "!"));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:gem/vuln-gem@1.0.0", UUID_A, WiringMode::Hosted)],
            );
            assert!(out.diagnostics.is_empty(), "{root}: {:#?}", out.diagnostics);
        }
        // A declaration of the nested manifest's own decides, as before.
        let p = Project::nested("services/api");
        p.write(
            "Gemfile",
            format!("{load}source \"https://gems.corp.example/\" do\n  gem \"vuln-gem\"\nend\n"),
        );
        p.write("../../Gemfile", block_gemfile(&index(UUID_A)));
        p.write("Gemfile.lock", merged_lock(&index(UUID_A), "!"));
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
    }

    /// A loaded manifest that is there and is not UTF-8 text may declare
    /// the gem any way: another loaded manifest's declaration confirms
    /// nothing beside it.
    #[tokio::test]
    async fn an_undecodable_loaded_manifest_is_not_taken_for_an_absent_one() {
        let direct = "  rack (= 2.2.3)!\n  sinatra\n  tilt\n";
        let p = Project::nested("services/api");
        p.write(
            "Gemfile",
            "eval_gemfile '../../Gemfile'\neval_gemfile 'more.rb'\n\ngem 'tilt'\n",
        );
        p.write("../../Gemfile", loaded_root_gemfile());
        p.write("more.rb", [0xff, 0xfe, b'\n', 0x80]);
        p.write("Gemfile.lock", hosted_rack_lock(direct));
        let out = run(&p).await;
        assert_manifest_withholds(&out, "a loaded manifest that is not UTF-8");
        assert!(
            out.diagnostics.iter().any(|d| d
                .detail
                .contains("more.rb (which Gemfile loads) is not UTF-8 text")),
            "{:#?}",
            out.diagnostics
        );
    }

    /// The message names the manifest that holds the declaration, and
    /// says which manifests were read when none declares the gem.
    #[tokio::test]
    async fn the_withheld_message_names_the_loaded_manifest() {
        let direct = "  rack (= 2.2.3)!\n  sinatra\n  tilt\n";
        let detail = |out: &Discovery| {
            let found = out
                .diagnostics
                .iter()
                .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                .unwrap_or_else(|| panic!("{:#?}", out.diagnostics));
            found.detail.clone()
        };
        let p = Project::nested("services/api");
        p.write("Gemfile", "eval_gemfile '../../Gemfile'\n\ngem 'tilt'\n");
        p.write(
            "../../Gemfile",
            manifest(&["gem \"sinatra\"".into(), "gem \"rack\", \"2.2.3\"".into()]),
        );
        p.write("Gemfile.lock", hosted_rack_lock(direct));
        let text = detail(&run(&p).await);
        assert!(
            text.contains("../../Gemfile (which Gemfile loads) declares rack with no source"),
            "{text}"
        );

        p.write("../../Gemfile", manifest(&["gem \"sinatra\"".into()]));
        let text = detail(&run(&p).await);
        assert!(
            text.contains("neither Gemfile nor ../../Gemfile, which it loads, declares rack"),
            "{text}"
        );
    }

    /// The vendored twin of the nested layout (#2908): the root project's
    /// managed block is part of the nested Gemfile, bundler reads its
    /// `path:` against the root Gemfile's directory, and the nested lock
    /// names the root's copy. The copy is the root project's, outside
    /// this one, so it is not attested here, and the message says whose
    /// it is and does not call the lock broken.
    #[tokio::test]
    async fn a_loaded_projects_vendored_copy_is_named_as_that_projects() {
        let rel = vendored_rel(UUID_A, "rack-2.2.3");
        let remote = format!("../../{rel}");
        let lock = format!(
            "PATH\n  remote: {remote}\n  specs:\n    rack (2.2.3)\n\nGEM\n  remote: \
             https://rubygems.org/\n  specs:\n    sinatra (2.1.0)\n      rack (~> 2.2)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 2.2.3)!\n  sinatra\n\nBUNDLED WITH\n   \
             2.5.23\n"
        );
        let invalid = |out: &Discovery| {
            assert!(out.refs.is_empty(), "{:#?}", out.refs);
            let found: Vec<&str> = out
                .diagnostics
                .iter()
                .filter(|d| d.code == DIAG_REF_INVALID)
                .map(|d| d.detail.as_str())
                .collect();
            assert_eq!(found.len(), 1, "{:#?}", out.diagnostics);
            found[0].to_string()
        };
        let p = Project::nested("services/api");
        p.write("Gemfile", "eval_gemfile '../../Gemfile'\n\ngem 'tilt'\n");
        p.write(
            "../../Gemfile",
            manifest(&[
                "gem \"sinatra\"".into(),
                vendored_decl("rack", "2.2.3", &rel),
            ]),
        );
        p.write("Gemfile.lock", &lock);
        let detail = invalid(&run(&p).await);
        assert!(
            detail.contains("is the vendored copy that ../../Gemfile declares")
                && detail.contains("Gemfile loads ../../Gemfile with `eval_gemfile`")
                && detail.contains("run `socket-patch vex` in that project"),
            "{detail}"
        );
        assert!(!detail.contains("inside the project"), "{detail}");

        // No loaded manifest declares that path: the message is the one
        // for a remote that is no vendored dir of this project.
        p.write("../../Gemfile", manifest(&["gem \"sinatra\"".into()]));
        let detail = invalid(&run(&p).await);
        assert!(detail.contains("inside the project"), "{detail}");
        let p = Project::nested("services/api");
        p.write("Gemfile", manifest(&["gem \"sinatra\"".into()]));
        p.write("Gemfile.lock", &lock);
        let detail = invalid(&run(&p).await);
        assert!(detail.contains("inside the project"), "{detail}");
    }

    /// A `path:` in a loaded manifest is read against that manifest's
    /// directory. A shared file at the project root names the project's
    /// own copy; one in another directory names another directory.
    #[tokio::test]
    async fn a_vendored_path_in_a_loaded_manifest_is_read_from_its_directory() {
        let rel = vendored_rel(UUID_A, "rack-2.2.3");
        let direct = "  rack (= 2.2.3)!\n  sinatra\n";
        let block = format!("{}\n", vendored_decl("rack", "2.2.3", &rel));

        let p = Project::new();
        p.write(
            "Gemfile",
            "source \"https://rubygems.org\"\n\ngem \"sinatra\"\neval_gemfile \"Gemfile.common\"\n",
        );
        p.write("Gemfile.common", &block);
        p.write("Gemfile.lock", vendored_rack_lock(direct));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Vendored)],
        );

        let p = Project::new();
        p.write(
            "Gemfile",
            "source \"https://rubygems.org\"\n\ngem \"sinatra\"\neval_gemfile \"shared/gems.rb\"\n",
        );
        p.write("shared/gems.rb", &block);
        p.write("Gemfile.lock", vendored_rack_lock(direct));
        let out = run(&p).await;
        assert_manifest_withholds(&out, "the path is under shared/");
    }

    /// The vendored twin: a `PATH` section the Gemfile's `path:` does not
    /// name is not what bundler installs (same real-bundler result as the
    /// hosted pairs). Unattributable, so the prune GC keeps the artifact.
    #[tokio::test]
    async fn a_vendored_section_the_manifest_does_not_name_is_not_a_ref() {
        let rel = vendored_rel(UUID_A, "rack-2.2.3");
        let direct = "  rack (= 2.2.3)!\n  sinatra\n";
        let cases: Vec<(&str, Option<String>, &str)> = vec![
            (
                "the Gemfile lost its `path:`",
                Some(manifest(&[
                    "gem \"rack\", \"2.2.3\"".into(),
                    "gem \"sinatra\"".into(),
                ])),
                direct,
            ),
            (
                "nothing declares the gem",
                Some(manifest(&["gem \"sinatra\"".into()])),
                "  sinatra\n",
            ),
            ("no Gemfile beside the lock", None, direct),
            (
                "the `path:` names another patch's copy",
                Some(manifest(&[vendored_decl(
                    "rack",
                    "2.2.3",
                    &vendored_rel(UUID_B, "rack-2.2.3"),
                )])),
                direct,
            ),
            (
                "the `path:` is the user's own fork",
                Some(manifest(&[vendored_decl("rack", "2.2.3", "../rack")])),
                direct,
            ),
            (
                "a `git:` beside the `path:`",
                Some(manifest(&[format!(
                    "gem \"rack\", \"2.2.3\", path: \"{rel}\", git: \"https://example.com/rack.git\""
                )])),
                direct,
            ),
        ];
        for (what, gemfile, dependencies) in cases {
            let p = Project::new();
            if let Some(gemfile) = gemfile {
                p.write("Gemfile", gemfile);
            }
            p.write("Gemfile.lock", vendored_rack_lock(dependencies));
            let out = run(&p).await;
            assert_manifest_withholds(&out, what);
            assert_eq!(
                out.vendored_claim("pkg:gem/rack@2.2.3", UUID_A, &rel),
                Some(false),
                "{what}"
            );
            assert!(out.shadowed.is_empty(), "{what}: {:#?}", out.shadowed);
        }
    }

    /// Every `path:` spelling `vendor` writes or keeps is the wiring.
    #[tokio::test]
    async fn a_vendored_section_the_manifest_names_is_a_ref() {
        let rel = vendored_rel(UUID_A, "rack-2.2.3");
        let direct = "  rack (= 2.2.3)!\n  sinatra\n";
        let head = "source \"https://rubygems.org\"\n\ngem \"sinatra\"\n";
        let forms = [
            vendored_decl("rack", "2.2.3", &rel),
            format!("gem 'rack', '2.2.3', path: '{rel}'"),
            format!("gem \"rack\", \"2.2.3\", path: \"./{rel}/\""),
            format!("gem \"rack\", \"2.2.3\", path: \"{rel}\", require: false # web"),
            format!("gem \"rack\", \"2.2.3\", path: \"{rel}\", \"require\": false, **OPTS"),
            format!("gem \"rack\", \"2.2.3\", path: \"{rel}\", :require => false"),
            format!("group :web do\n  gem \"rack\", \"2.2.3\", path: \"{rel}\"\nend"),
            // The managed block of a gem the Gemfile did not declare.
            format!(
                "# >>> socket-patch vendor (managed) >>>\n{}\n\
                 # <<< socket-patch vendor (managed) <<<",
                vendored_decl("rack", "2.2.3", &rel)
            ),
        ];
        for form in forms {
            for crlf in [false, true] {
                let gemfile = format!("{head}{form}\n");
                let gemfile = if crlf {
                    gemfile.replace('\n', "\r\n")
                } else {
                    gemfile
                };
                let p = Project::new();
                p.write("Gemfile", &gemfile);
                p.write("Gemfile.lock", vendored_rack_lock(direct));
                let out = run(&p).await;
                assert_refs(
                    &out,
                    &[("pkg:gem/rack@2.2.3", UUID_A, WiringMode::Vendored)],
                );
                assert!(out.diagnostics.is_empty(), "{form}: {:#?}", out.diagnostics);
            }
        }
    }

    /// Through the full orchestrator: the gem ref comes out of discovery.
    #[tokio::test]
    async fn orchestrator_includes_gem_refs() {
        let p = Project::new();
        p.copy_fixture("redirect/gem/bundler/basic/expected");
        let out = p.discover().await;
        assert!(out.wires(
            "pkg:gem/rails@7.0.0",
            "77777777-7777-7777-7777-777777777777",
            WiringMode::Hosted
        ));
    }
}
