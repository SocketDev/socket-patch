use socket_patch_core::crawlers::{
    CrawledPackage, CrawlerOptions, Ecosystem, NpmCrawler, PythonCrawler, RubyCrawler,
};
use socket_patch_core::utils::purl::strip_purl_qualifiers;
use socket_patch_core::utils::purl_key::PurlKey;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::args::GlobalArgs;

use socket_patch_core::crawlers::cargo_crawler::is_crates_io_index;
use socket_patch_core::crawlers::npm_crawler::{
    build_npm_purl, parse_package_name, with_manifest_peer_variants, LiveStoreEntries,
};
use socket_patch_core::crawlers::walk_pool;
use socket_patch_core::crawlers::CargoCrawler;
use socket_patch_core::crawlers::ComposerCrawler;
use socket_patch_core::crawlers::DenoCrawler;
use socket_patch_core::crawlers::GoCrawler;
use socket_patch_core::crawlers::MavenCrawler;
use socket_patch_core::crawlers::NuGetCrawler;

/// Whether [`crawl_ecosystems`] actually visits this PURL's ecosystem
/// in THIS process. An unrecognized `pkg:<type>/` (a newer CLI's ecosystem
/// in a committed manifest) has no crawler at all — for those, absence
/// from the crawl carries no information about whether the package is
/// installed. Callers that read "not in the crawl" as "no longer
/// installed" (scan's prune GC) must not judge them.
pub fn crawl_covers_purl(purl: &str) -> bool {
    Ecosystem::from_purl(purl).is_some()
}

/// Of `purls` (manifest keys), the Cargo ones whose agent-mode in-place
/// patch may still be on disk: a copy [`find_cargo_copies`] locates
/// (`shadowed_registry`: see there) with at least one file at its record's afterHash, or one that cannot be read to
/// tell (an I/O error, an unsafe key: kept fail-closed). Sorted.
///
/// Cargo is the one ecosystem whose patched copy outlives the project's
/// use of it: the registry cache is shared machine-wide and nothing
/// deletes a crate from it when a project vendors the crate (#336) or
/// stops locking it (#1278). Its manifest record holds the only
/// before-blobs that can restore that copy, so callers about to drop the
/// record must first restore the copy (`rollback`) or keep the record
/// (`scan --prune`). A vendored crate's committed copy under
/// `.socket/vendor/` is never one of these locations.
pub async fn cargo_copies_still_patched<'a>(
    manifest: &socket_patch_core::manifest::schema::PatchManifest,
    purls: impl IntoIterator<Item = &'a String>,
    options: &CrawlerOptions,
    blobs_path: &std::path::Path,
    shadowed_registry: bool,
) -> Vec<String> {
    let cargo = manifest_purls_of(manifest, purls, Ecosystem::Cargo);
    if cargo.is_empty() {
        return Vec::new();
    }
    let found = find_cargo_copies(cargo, options, shadowed_registry).await;
    purls_still_patched(manifest, &found, blobs_path).await
}

/// Of `purls` (manifest keys), the PyPI ones whose agent-mode in-place
/// patch may still be on disk, judged as [`cargo_copies_still_patched`]
/// judges a crate. Sorted.
///
/// A project with no environment of its own installs into an interpreter
/// it shares with the rest of the machine, and its crawl reports only the
/// packages it declares. A copy patched while the project declared the
/// package, or by a release whose project crawl read every interpreter and
/// tool environment on the machine, outlives that: nothing uninstalls it.
/// Its manifest record holds the only before-blobs that can restore the
/// copy, so `scan --prune` keeps the record. The copies looked up are the
/// ones `rollback` restores (by PURL, where `options` installs) and, for a
/// project that installs into a shared interpreter, the ones `rollback
/// --global` restores. A project with an environment of its own never
/// patched a copy outside it, so a same-version copy elsewhere on the
/// machine, patched under another project's record, does not keep this
/// project's.
pub async fn pypi_copies_still_patched<'a>(
    manifest: &socket_patch_core::manifest::schema::PatchManifest,
    purls: impl IntoIterator<Item = &'a String>,
    options: &CrawlerOptions,
    blobs_path: &std::path::Path,
) -> Vec<String> {
    pypi_copies_still_patched_within(manifest, purls, options, blobs_path, true).await
}

/// [`pypi_copies_still_patched`], with `machine: false` leaving out the
/// copies only `rollback --global` restores: what is left is what a plain
/// `rollback <purl>` reaches.
pub async fn pypi_copies_still_patched_within<'a>(
    manifest: &socket_patch_core::manifest::schema::PatchManifest,
    purls: impl IntoIterator<Item = &'a String>,
    options: &CrawlerOptions,
    blobs_path: &std::path::Path,
    machine: bool,
) -> Vec<String> {
    let pypi = manifest_purls_of(manifest, purls, Ecosystem::Pypi);
    if pypi.is_empty() {
        return Vec::new();
    }
    let partitioned = HashMap::from([(Ecosystem::Pypi, pypi)]);
    let mut found = find_all_packages_for_rollback(&partitioned, options, true).await;
    if let Some(machine) = additional_rollback_scope(options, Ecosystem::Pypi, machine).await {
        for (purl, paths) in find_all_packages_for_rollback(&partitioned, &machine, true).await {
            let copies = found.entry(purl).or_default();
            for path in paths {
                if !copies.contains(&path) {
                    copies.push(path);
                }
            }
        }
    }
    purls_still_patched(manifest, &found, blobs_path).await
}

/// The `purls` of `ecosystem` that `manifest` holds a record for.
fn manifest_purls_of<'a>(
    manifest: &socket_patch_core::manifest::schema::PatchManifest,
    purls: impl IntoIterator<Item = &'a String>,
    ecosystem: Ecosystem,
) -> Vec<String> {
    purls
        .into_iter()
        .filter(|p| Ecosystem::from_purl(p) == Some(ecosystem))
        .filter(|p| manifest.patches.contains_key(p.as_str()))
        .cloned()
        .collect()
}

/// The purls of `found` with a copy that may still carry its manifest
/// record's patch: at least one file at the record's afterHash, or one that
/// cannot be read to tell (an I/O error, an unsafe key: kept fail-closed).
/// Sorted.
async fn purls_still_patched(
    manifest: &socket_patch_core::manifest::schema::PatchManifest,
    found: &HashMap<String, Vec<PathBuf>>,
    blobs_path: &std::path::Path,
) -> Vec<String> {
    use socket_patch_core::patch::rollback::{verify_file_rollback, VerifyRollbackStatus};
    let mut patched = Vec::new();
    for (purl, paths) in found {
        let Some(record) = manifest.patches.get(purl) else {
            continue;
        };
        'copies: for path in paths {
            for (file, info) in &record.files {
                let v = verify_file_rollback(path, file, info, blobs_path).await;
                let still = match v.status {
                    VerifyRollbackStatus::Ready | VerifyRollbackStatus::MissingBlob => true,
                    VerifyRollbackStatus::NotFound => !v.is_absent(),
                    VerifyRollbackStatus::AlreadyOriginal | VerifyRollbackStatus::HashMismatch => {
                        false
                    }
                };
                if still {
                    patched.push(purl.clone());
                    break 'copies;
                }
            }
        }
    }
    patched.sort();
    patched
}

/// The copies reachable only with global rollback. Both the stale
/// notice and prune must use the same eligibility rule.
pub(crate) async fn additional_rollback_scope(
    options: &CrawlerOptions,
    ecosystem: Ecosystem,
    enabled: bool,
) -> Option<CrawlerOptions> {
    if !enabled {
        return None;
    }
    let reachable = match ecosystem {
        Ecosystem::Cargo => cargo_registry_is_shadowed(options).await,
        Ecosystem::Pypi => {
            PythonCrawler::new()
                .installs_into_a_shared_interpreter(options)
                .await
        }
        _ => false,
    };
    reachable.then(|| CrawlerOptions {
        cwd: options.cwd.clone(),
        global: true,
        global_prefix: None,
    })
}

async fn cargo_registry_is_shadowed(options: &CrawlerOptions) -> bool {
    let local = !options.global && options.global_prefix.is_none();
    let cargo_project =
        options.cwd.join("Cargo.toml").is_file() || options.cwd.join("Cargo.lock").is_file();
    local
        && cargo_project
        && CargoCrawler::new()
            .directory_source(&options.cwd)
            .await
            .is_some()
}

/// The copies of the Cargo `purls` [`find_all_packages_for_rollback`]
/// locates (the roots rollback restores), plus, with `shadowed_registry`,
/// the shared `$CARGO_HOME/registry/src` copies of a local Cargo project
/// whose cargo config replaces crates.io with a `cargo vendor` directory,
/// whose crawl searches only that dir — where
/// an apply from before `cargo vendor` may have left the patch. The prune
/// only reads them (its keep decision); rollback restores them only for a
/// vendored crate whose record it is about to drop (#336).
pub async fn find_cargo_copies(
    purls: Vec<String>,
    options: &CrawlerOptions,
    shadowed_registry: bool,
) -> HashMap<String, Vec<PathBuf>> {
    let partitioned = HashMap::from([(Ecosystem::Cargo, purls)]);
    let mut found = find_all_packages_for_rollback(&partitioned, options, true).await;
    if let Some(registry) =
        additional_rollback_scope(options, Ecosystem::Cargo, shadowed_registry).await
    {
        for (purl, paths) in find_all_packages_for_rollback(&partitioned, &registry, true).await {
            let copies = found.entry(purl).or_default();
            for path in paths {
                if !copies.contains(&path) {
                    copies.push(path);
                }
            }
        }
    }
    found
}

/// Every installed purl a package-name `target` selects, deduplicated and
/// sorted (a monorepo can hold the same release in several places).
/// `packages` is a crawl's result. Shared by the commands that take a
/// package name and look it up among what is installed (`get`, `show`).
pub(crate) fn installed_target_matches(
    target: &socket_patch_core::utils::target::Target,
    packages: &[socket_patch_core::crawlers::CrawledPackage],
) -> Vec<String> {
    let mut purls: Vec<String> = packages
        .iter()
        .filter(|pkg| target.matches_package(&pkg.purl))
        .map(|pkg| pkg.purl.clone())
        .collect();
    purls.sort();
    purls.dedup();
    purls
}

/// Partition PURLs by ecosystem, filtering by the `--ecosystems` flag if set.
pub fn partition_purls(
    purls: &[String],
    allowed_ecosystems: Option<&[String]>,
) -> HashMap<Ecosystem, Vec<String>> {
    let mut map: HashMap<Ecosystem, Vec<String>> = HashMap::new();
    for purl in purls {
        if let Some(eco) = Ecosystem::from_purl(purl) {
            if let Some(allowed) = allowed_ecosystems {
                if !allowed.iter().any(|a| a == eco.cli_name()) {
                    continue;
                }
            }
            map.entry(eco).or_default().push(purl.clone());
        }
    }
    map
}

/// Why [`partition_purls`] has no ecosystem for a manifest key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedKey {
    /// A purl whose type this CLI has no crawler for: an ecosystem a newer
    /// socket-patch recorded, or a known type in another case (`pkg:NPM/…`;
    /// every lookup here compares the lowercase type).
    Ecosystem,
    /// Not a `pkg:<type>/<name>` purl at all: no version of the CLI can
    /// match it to a package.
    NotAPurl,
}

impl UnsupportedKey {
    /// The event `errorCode`: `unsupported_ecosystem` is a skip (a newer
    /// CLI's ecosystem in a committed manifest must not fail an older CLI's
    /// run, as the scan prune exempts it: [`crawl_covers_purl`]),
    /// `invalid_purl` a failure.
    pub fn code(self) -> &'static str {
        match self {
            UnsupportedKey::Ecosystem => "unsupported_ecosystem",
            UnsupportedKey::NotAPurl => "invalid_purl",
        }
    }

    /// Why `key`'s patch was left alone.
    pub fn detail(self, key: &str) -> String {
        match self {
            UnsupportedKey::Ecosystem => match recased_type(key) {
                Some(lower) => format!(
                    "purl types are lowercase: this version of socket-patch reads the key \
                     only as `pkg:{lower}/`, so its patch was left alone"
                ),
                None => format!(
                    "this version of socket-patch does not support `{}` packages (a newer \
                     version may have recorded the patch), so it was left alone",
                    key.split_once('/').map_or(key, |(prefix, _)| prefix)
                ),
            },
            UnsupportedKey::NotAPurl => {
                "the manifest key is not a package URL (`pkg:<type>/<name>@<version>`), so its \
                 patch cannot be matched to a package; correct the key in the manifest or \
                 remove the entry"
                    .to_string()
            }
        }
    }
}

/// The lowercase spelling of `key`'s purl type when only its case keeps it
/// from being a supported ecosystem (`pkg:NPM/x` → `npm`).
fn recased_type(key: &str) -> Option<String> {
    let (ty, rest) = key.strip_prefix("pkg:")?.split_once('/')?;
    let lower = ty.to_ascii_lowercase();
    Ecosystem::from_purl(&format!("pkg:{lower}/{rest}")).map(|_| lower)
}

/// The manifest keys in `purls` that no crawler of this CLI can look for,
/// sorted. [`partition_purls`] drops them whatever the filter, so a command
/// that partitions the manifest must name them itself: a clean run over
/// records it never looked at reads as "patched" (or "rolled back").
///
/// Empty under `--ecosystems`: the user scoped the run to ecosystems this
/// CLI knows, and such a key is in none of them
/// ([`GlobalArgs::purl_ecosystem_selected`]).
pub fn unsupported_keys<'a>(
    common: &GlobalArgs,
    purls: impl IntoIterator<Item = &'a String>,
) -> Vec<(String, UnsupportedKey)> {
    let mut keys: Vec<(String, UnsupportedKey)> = purls
        .into_iter()
        .filter(|purl| Ecosystem::from_purl(purl).is_none() && common.purl_ecosystem_selected(purl))
        .map(|purl| {
            let well_formed = purl
                .strip_prefix("pkg:")
                .and_then(|rest| rest.split_once('/'))
                .is_some_and(|(ty, name)| {
                    !name.is_empty()
                        && ty.starts_with(|c: char| c.is_ascii_alphabetic())
                        && ty
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
                });
            let kind = if well_formed {
                UnsupportedKey::Ecosystem
            } else {
                UnsupportedKey::NotAPurl
            };
            (purl.clone(), kind)
        })
        .collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    keys
}

/// The `skipped` events for the unsupported-ecosystem keys among `keys`
/// (`what` is what the command would have done: "applied", "checked",
/// "rolled back"), and the one run warning naming them; `None` without any.
pub fn unsupported_ecosystem_report(
    keys: &[(String, UnsupportedKey)],
    what: &str,
) -> Option<(
    Vec<crate::json_envelope::PatchEvent>,
    crate::json_envelope::RunWarning,
)> {
    use crate::json_envelope::{PatchAction, PatchEvent, RunWarning};
    let skipped: Vec<&String> = keys
        .iter()
        .filter(|(_, kind)| *kind == UnsupportedKey::Ecosystem)
        .map(|(key, _)| key)
        .collect();
    if skipped.is_empty() {
        return None;
    }
    let events = skipped
        .iter()
        .map(|key| {
            PatchEvent::new(PatchAction::Skipped, key.as_str()).with_reason(
                UnsupportedKey::Ecosystem.code(),
                UnsupportedKey::Ecosystem.detail(key),
            )
        })
        .collect();
    let one = skipped.len() == 1;
    let named: Vec<String> = skipped
        .iter()
        .map(|key| match recased_type(key) {
            Some(lower) => format!("{key} (purl types are lowercase: use `pkg:{lower}/`)"),
            None => key.to_string(),
        })
        .collect();
    let detail = format!(
        "{} not {what}: {} this version of socket-patch does not support (a newer version \
         may have recorded {}): {}",
        crate::ui::plural(skipped.len(), "manifest patch was", "manifest patches were"),
        if one {
            "its purl has a type"
        } else {
            "their purls have types"
        },
        if one { "it" } else { "them" },
        named.join(", "),
    );
    Some((
        events,
        RunWarning::new(UnsupportedKey::Ecosystem.code(), detail),
    ))
}

/// Standard scan-one-ecosystem pattern: discover source paths, run
/// `find_by_purls` on each, and merge results into `$out` keyed by PURL
/// with the ecosystem's `$on_match` merge (first-wins, or every copy for
/// npm, cargo and the release-variant ecosystems).
///
/// `$using_label` is the noun in "Using <X> at: <path>" for global
/// scans; pass `""` to suppress that line. The banner is progress chrome
/// and goes to STDERR like the macro's two warnings: stdout belongs to
/// `--json` envelopes and the VEX document, so a caller that forgets to
/// fold `json` into `$silent` cannot corrupt them.
macro_rules! scan_ecosystem {
    (
        out = $out:ident,
        partitioned = $partitioned:expr,
        eco = $eco:expr,
        options = $options:expr,
        silent = $silent:expr,
        crawler = $crawler:expr,
        get_paths = $get_paths:ident,
        using_label = $using_label:expr,
        err_label = $err_label:expr,
        purls_override = $purls_override:expr,
        on_match = $on_match:expr $(,)?
    ) => {{
        if let Some(purls) = $partitioned.get(&$eco) {
            if !purls.is_empty() {
                let crawler = $crawler;
                let purls_to_use: Vec<String> = $purls_override(purls);
                match crawler.$get_paths($options).await {
                    Ok(paths) => {
                        let using: &str = $using_label;
                        if !using.is_empty()
                            && ($options.global || $options.global_prefix.is_some())
                            && !$silent
                        {
                            // Status chrome: stderr, so it can never reach a
                            // machine stream (`--json` envelope, vex document).
                            if let Some(first) = paths.first() {
                                eprintln!("Using {} at: {}", using, first.display());
                            }
                        }
                        for path in &paths {
                            match crawler.find_by_purls(path, &purls_to_use).await {
                                Ok(packages) => {
                                    $on_match(&mut $out, purls, packages);
                                }
                                Err(e) => {
                                    if !$silent {
                                        eprintln!(
                                            "Warning: Failed to scan {}: {}",
                                            path.display(),
                                            e
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if !$silent {
                            eprintln!("Warning: Failed to find {}: {}", $err_label, e);
                        }
                    }
                }
            }
        }
    }};
}

/// Signature shared by the `dispatch_find` merges (`merge_first_wins`,
/// `merge_variant_copies`, `merge_qualified`).
/// `dispatch_find` swaps between them so the rollback path can fan one
/// crawler result back out to every caller-supplied qualified PURL. The
/// output map holds a `Vec` of paths per PURL: most ecosystems install one
/// physical copy of a `name@version`, but npm genuinely nests duplicates
/// (see `merge_npm_copies`), so the type itself must be able to carry more
/// than one.
type MergeFn = fn(&mut HashMap<String, Vec<PathBuf>>, &[String], HashMap<String, CrawledPackage>);

/// Push `path` under `purl` unless that exact path is already recorded —
/// keeps discovery order (root/first-found first) while deduping a path
/// reached twice across the macro's per-source-path calls.
fn push_path(out: &mut HashMap<String, Vec<PathBuf>>, purl: String, path: PathBuf) {
    let paths = out.entry(purl).or_default();
    if !paths.contains(&path) {
        paths.push(path);
    }
}

/// Default merge for the single-copy ecosystems (go / composer / nuget /
/// deno): keep the FIRST path discovered per PURL, matching the
/// historical `HashMap<String, PathBuf>` first-wins contract exactly. These
/// ecosystems resolve one logical install per `name@version`, but the same
/// install is legitimately reachable from several source roots (e.g. NuGet's
/// global cache *and* a project-local packages folder). Patching each root
/// would re-apply to what is effectively the same package — a scope-expanding
/// behavior change that is out of scope for the npm multi-copy fix and would,
/// for a shared global cache, mutate state other projects rely on. Fanning out
/// to genuinely-distinct installs is an explicit, separately-tested decision
/// per ecosystem: npm (`merge_npm_copies`) and cargo's registry index dirs
/// (`select_cargo_copies`).
fn merge_first_wins(
    out: &mut HashMap<String, Vec<PathBuf>>,
    _purls: &[String],
    packages: HashMap<String, CrawledPackage>,
) {
    for (purl, pkg) in packages {
        // First source root to resolve this PURL wins; later roots that
        // resolve the same PURL are ignored (true first-wins).
        let paths = out.entry(purl).or_default();
        if paths.is_empty() {
            paths.push(pkg.path);
        }
    }
}

/// Release-variant merge for the APPLY path: keyed by the crawler-returned
/// base PURL (apply's variant loop groups by base), accumulating EVERY
/// distinct path discovered across the ecosystem's source roots in
/// discovery (precedence) order. The gem crawler legitimately discovers
/// several coexisting stores holding REAL physical copies of one
/// `gem@version` (bundler's scoped `<engine>/<abi>/gems` beside the flat
/// `gems/` layout, or an env `BUNDLE_PATH` store) — first-wins would drop
/// the second copy, so apply would patch one store while the other bundler
/// loads pristine bytes. Collapsing consumers still take the first
/// (highest-precedence) path; apply fans out per-copy for gem and Maven
/// (`~/.m2` and each Gradle cache are distinct installs some build reads;
/// PyPI keeps its one-install-dir contract — see the apply variant loop).
fn merge_variant_copies(
    out: &mut HashMap<String, Vec<PathBuf>>,
    _purls: &[String],
    packages: HashMap<String, CrawledPackage>,
) {
    for (purl, pkg) in packages {
        push_path(out, purl, pkg.path);
    }
}

/// The copies of a crates.io crate among `found`, every same-`name@version`
/// copy of the crawl's roots in listing order: EVERY crates.io copy, one
/// per registry index dir. The shared registry cache extracts a crate once
/// per index dir (`index.crates.io-6f17d22bba15001f` for cargo 1.70–1.84,
/// `index.crates.io-1949cf8c6b5b557f` for cargo ≥ 1.85, the git index's),
/// and each cargo builds from its own. First-wins patched, checked and
/// restored only the copy in the first dir in listing order, so a project
/// on the other cargo kept building the unpatched crate while `apply`
/// reported success and `vex` attested it (#339).
///
/// A `pkg:cargo` PURL names a crates.io crate, so a same-`name@version`
/// copy in another registry's dir (a private registry, a hosted Socket
/// patch registry) is a different crate, unless it is `mirrored`: the
/// crates.io crate under a registry mirror's dir ([`select_cargo_copies`]),
/// listed after the crates.io copies. With neither kind of copy the single
/// first-found one is kept, as it always was. A `cargo vendor` tree or
/// `--global-prefix` is one root, so one copy.
fn crates_io_crate_copies(
    found: Vec<PathBuf>,
    mirrored: impl Fn(&std::path::Path) -> bool,
) -> Vec<PathBuf> {
    let (mut copies, others): (Vec<PathBuf>, Vec<PathBuf>) =
        found.into_iter().partition(|path| is_crates_io_copy(path));
    let (mirrored, others): (Vec<PathBuf>, Vec<PathBuf>) =
        others.into_iter().partition(|path| mirrored(path));
    copies.extend(mirrored);
    if copies.is_empty() {
        copies.extend(others.into_iter().next());
    }
    copies
}

/// Which cache copies in another registry's directory a Cargo lookup
/// counts as the crates.io crate ([`select_cargo_copies`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum CargoMirrors {
    /// The ones the project's build can read: only where its cargo config
    /// replaces crates.io with a registry mirror or a local registry. For
    /// the commands that patch or attest the build's copies.
    Built,
    /// Any an agent run may have patched, whatever the cargo config says
    /// now: the project may have dropped its mirror or run `cargo vendor`
    /// since, and a global lookup has no project. For the commands that
    /// restore a copy or decide whether its record can go, which must find
    /// every copy an earlier `apply` reached.
    Patched,
}

/// Narrow every Cargo purl of `found` (each with all the copies the crawl's
/// roots hold) to the copies of its crate: [`crates_io_crate_copies`].
///
/// Where the project's cargo config replaces crates.io with a registry
/// mirror or a local registry, cargo builds the copy in that source's dir
/// of the cache, and the shared cache often holds a crates.io copy of the
/// same release beside it (another project's, or one fetched before the
/// mirror was configured). Taking the crates.io copies alone patched,
/// checked and attested a copy the project never builds, and restored it
/// while the record of the built copy was dropped (#2909). The mirror's
/// copy is told from another registry's crate by the archive cargo
/// unpacked it from (`CratesIoMirror`).
async fn select_cargo_copies(
    found: &mut HashMap<String, Vec<PathBuf>>,
    options: &CrawlerOptions,
    mirrors: CargoMirrors,
) {
    // Resolved once, and only for a purl with a copy to identify.
    let mut mirror = None;
    for (purl, paths) in found.iter_mut() {
        if Ecosystem::from_purl(purl) != Some(Ecosystem::Cargo) {
            continue;
        }
        let mut mirrored: HashSet<PathBuf> = HashSet::new();
        if paths.len() > 1 && !paths.iter().all(|path| is_crates_io_copy(path)) {
            let mirror = match &mirror {
                Some(mirror) => mirror,
                None => {
                    let crawler = CargoCrawler::new();
                    mirror.insert(match mirrors {
                        CargoMirrors::Built => crawler.crates_io_mirror(options).await,
                        CargoMirrors::Patched => {
                            Some(crawler.earlier_crates_io_mirror(options).await)
                        }
                    })
                }
            };
            if let Some(mirror) = mirror {
                for path in paths.iter().filter(|path| !is_crates_io_copy(path)) {
                    if mirror.unpacked_crates_io_crate(purl, path).await {
                        mirrored.insert(path.clone());
                    }
                }
            }
        }
        *paths = crates_io_crate_copies(std::mem::take(paths), |path| mirrored.contains(path));
    }
}

/// Whether `crate_dir` sits in a crates.io index dir of the registry
/// cache ([`is_crates_io_index`]).
fn is_crates_io_copy(crate_dir: &std::path::Path) -> bool {
    crate_dir.parent().is_some_and(is_crates_io_index)
}

/// npm merge: the npm crawler returns EVERY physical copy of each PURL
/// (nested duplicates, diamonds, `file:` dups), so fold every path in.
/// A one-path `HashMap<String, PathBuf>` would silently drop every copy
/// after the first.
fn merge_npm_copies(
    out: &mut HashMap<String, Vec<PathBuf>>,
    _purls: &[String],
    packages: HashMap<String, Vec<CrawledPackage>>,
) {
    for (purl, copies) in packages {
        for pkg in copies {
            push_path(out, purl.clone(), pkg.path);
        }
    }
}

/// `paths` in order with every path that resolves to an already-listed
/// directory dropped: two discovered site-packages paths can name ONE
/// directory (a `lib64 -> lib` symlink, a symlinked venv), as can two npm
/// copies (see [`distinct_npm_copies`]), and patching it twice would report
/// the second pass `already_patched`. A path that can't be canonicalized is
/// kept as-is.
pub(crate) async fn distinct_install_dirs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let key = tokio::fs::canonicalize(path)
            .await
            .unwrap_or_else(|_| path.clone());
        if seen.insert(key) {
            out.push(path.clone());
        }
    }
    out
}

/// Collapse each npm PURL's copies to distinct physical directories, in
/// discovery order (the first spelling of each directory wins). The
/// resolver walks every `node_modules` root, so a pnpm / Bun isolated
/// workspace yields one copy twice: as the root's `.pnpm` store entry and
/// as a member's `packages/a/node_modules/<dep>` link to it. Visiting both
/// patched (or restored) it once and reported the second visit as a
/// phantom `already_patched` / already-original event (#633). The map
/// itself keeps every spelling, because path targets (`scan` / `rollback
/// packages/a`) select a copy by the member's link; only the commands that
/// act per copy collapse it. Genuinely distinct copies (nested duplicates,
/// store peer variants) have distinct real paths and are all kept.
pub(crate) async fn distinct_npm_copies(map: &mut HashMap<String, Vec<PathBuf>>) {
    for (purl, paths) in map.iter_mut() {
        if paths.len() > 1 && Ecosystem::from_purl(purl) == Some(Ecosystem::Npm) {
            *paths = distinct_install_dirs(paths).await;
        }
    }
}

/// Release-variant merge: the crawler is queried with base PURLs (no
/// `?qualifiers`); fan the resulting paths back out to every qualified
/// caller-supplied PURL that strips to the same base. Used for the
/// release-variant ecosystems (PyPI / RubyGems / Maven) so a single
/// installed package directory is mapped to every manifest variant for
/// later hash-based selection.
fn merge_qualified(
    out: &mut HashMap<String, Vec<PathBuf>>,
    purls: &[String],
    packages: HashMap<String, CrawledPackage>,
) {
    for qualified in purls {
        if let Some(pkg) = packages.get(strip_purl_qualifiers(qualified)) {
            push_path(out, qualified.clone(), pkg.path.clone());
        }
    }
}

/// Strip qualifiers and dedupe — the crawler only needs the base PURL of
/// a release-variant ecosystem; the variant is resolved later by hashing
/// the installed files.
fn dedup_qualified_purls(purls: &[String]) -> Vec<String> {
    purls
        .iter()
        .map(|p| strip_purl_qualifiers(p).to_string())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect()
}

fn passthrough_purls(purls: &[String]) -> Vec<String> {
    purls.to_vec()
}

/// Drive every enabled ecosystem's find-by-purls path, accumulating
/// into one `purl -> path` map.
///
/// `variant_merge` lets the rollback variant fan a single crawler result
/// out to every caller-supplied qualified PURL; every other ecosystem
/// inserts the crawler-returned PURL with its own fixed merge. It is
/// applied to the release-variant ecosystems (PyPI / RubyGems / Maven),
/// which are also queried with deduped base PURLs.
///
/// `npm_roots`, when given, are the `node_modules` roots an earlier crawl of
/// the same options and (untouched) tree walked — used instead of walking
/// the tree for them again ([`NpmRootsCrawler`]).
async fn dispatch_find(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
    variant_merge: MergeFn,
    npm_roots: Option<&[PathBuf]>,
    cargo_mirrors: CargoMirrors,
) -> HashMap<String, Vec<PathBuf>> {
    let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Npm,
        options = options,
        silent = silent,
        crawler = NpmRootsCrawler {
            roots: npm_roots,
            crawler: NpmCrawler::for_options(options),
        },
        get_paths = get_node_modules_paths,
        using_label = "global npm packages",
        err_label = "npm packages",
        purls_override = passthrough_purls,
        // npm's crawler returns EVERY physical copy per PURL; fold them all
        // in (multi-copy silent-partial fix) rather than first-wins.
        on_match = merge_npm_copies,
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Pypi,
        options = options,
        silent = silent,
        crawler = PythonCrawler::new(),
        get_paths = get_site_packages_paths,
        using_label = "",
        err_label = "Python packages",
        purls_override = dedup_qualified_purls,
        on_match = variant_merge,
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Cargo,
        options = options,
        silent = silent,
        crawler = CargoCrawler,
        get_paths = get_crate_source_paths,
        using_label = "cargo crate sources",
        err_label = "Cargo crates",
        purls_override = passthrough_purls,
        // Every root's copy; `select_cargo_copies` keeps the crate's own.
        on_match = merge_variant_copies,
    );
    // On the heap: the config and archive reads are not this future's to
    // carry (`boxed` would cost it `Send`).
    Box::pin(select_cargo_copies(&mut out, options, cargo_mirrors)).await;

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Gem,
        options = options,
        silent = silent,
        crawler = GemCopiesCrawler,
        get_paths = get_gem_paths,
        using_label = "ruby gem paths",
        err_label = "Ruby gems",
        // RubyGems has per-platform release variants (`?platform=`); the
        // crawler emits the base PURL and the platform is resolved by
        // hashing the installed files, same as PyPI.
        purls_override = dedup_qualified_purls,
        // One gem home can hold a version's ruby-platform AND platform
        // builds; fold every copy in (#1092).
        on_match = |out: &mut HashMap<String, Vec<PathBuf>>,
                    purls: &[String],
                    packages: HashMap<String, Vec<CrawledPackage>>| {
            merge_each_copy(variant_merge, out, purls, packages)
        },
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Golang,
        options = options,
        silent = silent,
        crawler = GoCrawler,
        get_paths = get_module_cache_paths,
        using_label = "Go module cache",
        err_label = "Go modules",
        purls_override = passthrough_purls,
        on_match = merge_first_wins,
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Maven,
        options = options,
        silent = silent,
        crawler = MavenCrawler,
        // Every cache holding a copy: `~/.m2` first, then each Gradle
        // `files-2.1` (the user home's and the read-only one), whose
        // version dirs every join site expands through
        // `gradle_cache::installed_copies`. `variant_merge` keeps every
        // distinct copy (`push_path`), and the Maven join sites
        // ([`JvmScope`]) split them into the copies a build consumes.
        get_paths = get_maven_copy_paths,
        using_label = "Maven repository",
        err_label = "Maven packages",
        // Maven has per-classifier release variants
        // (`?classifier=&ext=`) that coexist as distinct jars in
        // one version dir; the crawler emits the base PURL and
        // each variant is resolved by hashing its jar file.
        purls_override = dedup_qualified_purls,
        on_match = variant_merge,
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Composer,
        options = options,
        silent = silent,
        crawler = ComposerCrawler,
        get_paths = get_vendor_paths,
        using_label = "PHP vendor packages",
        err_label = "PHP packages",
        purls_override = passthrough_purls,
        on_match = merge_first_wins,
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Nuget,
        options = options,
        silent = silent,
        crawler = NuGetCrawler,
        get_paths = get_nuget_package_paths,
        using_label = "NuGet packages",
        err_label = "NuGet packages",
        purls_override = passthrough_purls,
        on_match = merge_first_wins,
    );

    scan_ecosystem!(
        out = out,
        partitioned = partitioned,
        eco = Ecosystem::Deno,
        options = options,
        silent = silent,
        crawler = DenoCrawler,
        get_paths = get_jsr_cache_paths,
        using_label = "Deno JSR cache",
        err_label = "Deno JSR packages",
        purls_override = passthrough_purls,
        on_match = merge_first_wins,
    );

    out
}

/// Collapse a multi-copy map to one representative path per PURL (the
/// first-discovered — root-copy-first for npm). Consumers that only need
/// "is it installed / where is a representative copy" (`vendor`, `vex`,
/// `get`, `repair vendor`) use the collapsing wrappers below
/// (`HashMap<String, PathBuf>`). `apply` and
/// `rollback` — which must touch EVERY copy — use the `_all` variants.
pub(crate) fn collapse_to_first(multi: HashMap<String, Vec<PathBuf>>) -> HashMap<String, PathBuf> {
    multi
        .into_iter()
        .filter_map(|(purl, paths)| paths.into_iter().next().map(|p| (purl, p)))
        .collect()
}

/// For each ecosystem in the partitioned map, create the crawler, discover
/// source paths, and look up the given PURLs. Returns a unified `purl ->
/// [paths]` map carrying EVERY physical copy (npm nests duplicates) the
/// project consumes: a Cargo or gem copy it never builds or loads is left
/// out (see the two `retain_*` calls). Used by `apply`, which patches all
/// of them, and by `vendor` to ask whether they all hold a patch.
pub async fn find_all_packages_for_purls(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
) -> HashMap<String, Vec<PathBuf>> {
    // Release-variant ecosystems accumulate every distinct discovered copy
    // (base-PURL keyed) instead of first-wins: the gem crawler surfaces
    // coexisting bundler stores whose copies apply must ALL patch. The
    // rollback variant below gets the same multi-copy carry from
    // `merge_qualified`'s `push_path`. Cargo keeps every registry index
    // copy (`select_cargo_copies`); the single-copy ecosystems keep true
    // first-wins via their own `merge_first_wins` wiring in
    // `dispatch_find`. An npm purl with no copy can still be reached
    // through a workspace member's alias link (#1494).
    let mut found = dispatch_find_with_npm_links(
        partitioned,
        options,
        silent,
        merge_variant_copies,
        None,
        NpmLinks::ForUnresolved,
        CargoMirrors::Built,
    )
    .await;
    retain_locked_cargo_copies(&mut found, options).await;
    // Boxed, so that this future, which its callers build in their own
    // frames, does not grow by the gem probes.
    boxed(|| retain_bundler_loaded_gem_copies(&mut found, options)).await;
    found
}

/// Drop the Cargo copies a local project's build never consumes: a
/// registry-cache copy of a crate its `Cargo.lock` takes from a path, git
/// or `[patch]` source instead (`CargoCrawler::locked_registry_crates`).
/// The cache is shared machine-wide, so such a copy is often there, and
/// patching or attesting it would vouch for code cargo does not build
/// (#506). Only the commands that patch or attest call this: rollback and
/// `scan --prune` still find the copy, since an earlier apply may have
/// patched it (#1278).
async fn retain_locked_cargo_copies(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    options: &CrawlerOptions,
) {
    let is_cargo = |purl: &str| Ecosystem::from_purl(purl) == Some(Ecosystem::Cargo);
    if !copies.keys().any(|purl| is_cargo(purl)) {
        return;
    }
    let Some(locked) = CargoCrawler::new().locked_registry_crates(options).await else {
        return;
    };
    copies.retain(|purl, _| !is_cargo(purl) || locked.contains_purl(purl));
}

/// The name of the gem `purl`, whatever its version or qualifiers; `None`
/// for a purl of another ecosystem.
pub(crate) fn gem_name(purl: &str) -> Option<&str> {
    strip_purl_qualifiers(purl)
        .strip_prefix("pkg:gem/")
        .and_then(|coordinate| coordinate.rsplit_once('@'))
        .map(|(name, _)| name)
}

/// The gems the Bundler lock of the project at `cwd` takes from a `GIT`
/// or `PATH` section, by name (`gem_checkout_sources_in`): Bundler loads
/// the checkout or the directory, and no installed registry copy of the
/// gem. Empty when no lock was read.
pub(crate) async fn gem_checkout_sources(
    cwd: &Path,
) -> HashMap<String, socket_patch_core::formats::gem::CheckoutSource> {
    use socket_patch_core::vendor::lock_inventory::{gem_checkout_sources_in, ProjectView};
    gem_checkout_sources_in(&ProjectView::Disk(cwd)).await
}

/// The name and version of the gem `purl`, qualifiers dropped; `None` for
/// a purl of another ecosystem.
fn gem_name_and_version(purl: &str) -> Option<(&str, &str)> {
    strip_purl_qualifiers(purl)
        .strip_prefix("pkg:gem/")
        .and_then(|coordinate| coordinate.rsplit_once('@'))
}

/// The versions a Bundler lock lists each gem at, by name.
pub(crate) type GemLockedVersions = HashMap<String, std::collections::BTreeSet<String>>;

/// The versions the Bundler lock of the project at `cwd` lists each gem
/// at (`gem_locked_versions_in`). `None` when no lock was read, or it is
/// one Bundler would refuse: nothing then says which version of a gem the
/// project runs.
pub(crate) async fn gem_locked_versions(cwd: &Path) -> Option<GemLockedVersions> {
    use socket_patch_core::vendor::lock_inventory::{gem_locked_versions_in, ProjectView};
    gem_locked_versions_in(&ProjectView::Disk(cwd)).await
}

/// The versions `locked` lists the gem `purl` at, when it lists the gem
/// and none of them is the purl's own: the project moved off the purl's
/// version. `None` when the lock does not list the gem at all (nothing
/// says the project replaced it), or lists the purl's version. A purl
/// whose version carries a platform (`1.18.9-x86_64-linux`) is listed by
/// its version's entry.
pub(crate) fn gem_versions_locked_instead<'a>(
    locked: &'a GemLockedVersions,
    purl: &str,
) -> Option<&'a std::collections::BTreeSet<String>> {
    let (name, version) = gem_name_and_version(purl)?;
    let listed = locked.get(name).filter(|listed| !listed.is_empty())?;
    let is_own = |entry: &String| {
        version == entry
            || version
                .strip_prefix(entry.as_str())
                .is_some_and(|platform| platform.starts_with('-'))
    };
    (!listed.iter().any(is_own)).then_some(listed)
}

/// How far below the project root [`other_gem_lock_versions`] looks for
/// another Bundler lock: `gemfiles/rails_7/Gemfile.lock`,
/// `spec/gemfiles/rails_7.gemfile.lock`, `apps/api/Gemfile.lock`.
const OTHER_GEM_LOCK_DEPTH: usize = 3;

/// How many directories [`other_gem_lock_versions`] reads before it gives
/// up on a tree too large to answer for.
const OTHER_GEM_LOCK_DIRS: usize = 2_000;

/// The versions every other Bundler lock of the project at `cwd` names
/// each gem at: the `*.lock` and `*.locked` files in the project and up
/// to [`OTHER_GEM_LOCK_DEPTH`] directories below it (`Gemfile.next.lock`,
/// `gemfiles/rails_7.gemfile.lock`, `gemfiles/rails_7/Gemfile.lock`, a
/// nested project's own lock: what Appraisal, a hand-kept
/// `BUNDLE_GEMFILE` matrix and a monorepo write). With one `BUNDLE_PATH`
/// for all of them, such a gemfile's gems are installed into the same
/// path, and a run under that gemfile loads them.
///
/// Read to keep a copy, so read leniently (`listed_versions`): a lock
/// with a merge conflict lists both sides, bytes that are not UTF-8 are
/// replaced, and a file that is no Bundler lock lists nothing. Hidden
/// directories, `node_modules` and the `skip` directories (the Bundler
/// stores themselves) are not searched: an installed gem ships no lock
/// the project runs under.
///
/// `None` when a lock file or a searched directory could not be read, or
/// the tree is larger than [`OTHER_GEM_LOCK_DIRS`] directories: some lock
/// may list a version this did not see.
async fn other_gem_lock_versions(
    cwd: &Path,
    skip: &[PathBuf],
    except: Option<&Path>,
) -> Option<GemLockedVersions> {
    let mut versions = GemLockedVersions::new();
    let mut pending = vec![(cwd.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        visited += 1;
        if visited > OTHER_GEM_LOCK_DIRS {
            return None;
        }
        // A directory that cannot be listed may hold a lock.
        let mut entries = tokio::fs::read_dir(&dir).await.ok()?;
        while let Some(entry) = entries.next_entry().await.ok()? {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            // Through a symlink: `gemfiles` may be one. The depth and the
            // directory count bound a link that loops. A dangling link
            // names nothing to read.
            let Ok(kind) = tokio::fs::metadata(&path).await else {
                continue;
            };
            if kind.is_dir() {
                let searched = depth < OTHER_GEM_LOCK_DEPTH
                    && !name.starts_with('.')
                    && name != "node_modules"
                    && !skip.iter().any(|store| path.starts_with(store));
                if searched {
                    pending.push((path, depth + 1));
                }
                continue;
            }
            if !(name.ends_with(".lock") || name.ends_with(".locked")) || except == Some(&path) {
                continue;
            }
            let bytes = socket_patch_core::utils::fs::read_regular_to_bytes(&path)
                .await
                .ok()?;
            let text = String::from_utf8_lossy(&bytes);
            for (gem, listed) in socket_patch_core::formats::gem::listed_versions(&text) {
                versions.entry(gem).or_default().extend(listed);
            }
        }
    }
    Some(versions)
}

/// Drop the copies in the project's own Bundler path (`stores`) of a gem
/// version the project's lock moved off: the lock lists the gem, and at
/// other versions only ([`gem_versions_locked_instead`]). `bundle install`
/// leaves the old version's copy in the path (only `bundle clean` removes
/// it), and Bundler activates the version the lock lists, so the copy is
/// not code the project runs (#2565). A purl left with no copy is dropped.
///
/// Kept as they were:
///
/// - every copy when no lock was read, or Bundler would refuse it;
/// - a copy of a gem the lock does not list at all;
/// - a version another Bundler lock of the project names
///   ([`other_gem_lock_versions`]): a run under that gemfile loads it.
///   Every copy stays when those locks could not all be read;
/// - a copy outside `stores`. Without a path of the project's own,
///   Bundler installs into the gem home every project shares, and the
///   contract counts every copy there as the project's;
/// - the gems of `disclosed` (see
///   [`drop_registry_copies_of_checkout_gems`]).
async fn drop_store_copies_of_replaced_versions(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    cwd: &Path,
    stores: &[PathBuf],
    disclosed: &HashSet<PurlKey>,
) {
    let in_store = |path: &PathBuf| stores.iter().any(|store| path.starts_with(store));
    if !copies.values().flatten().any(in_store) {
        return;
    }
    let Some(locked) = gem_locked_versions(cwd).await else {
        return;
    };
    let replaced: Vec<String> = copies
        .iter()
        .filter(|(purl, paths)| {
            paths.iter().any(in_store)
                && !disclosed.contains(&PurlKey::new(purl))
                && gem_versions_locked_instead(&locked, purl).is_some()
        })
        .map(|(purl, _)| purl.clone())
        .collect();
    if replaced.is_empty() {
        return;
    }
    let Some(elsewhere) = other_gem_lock_versions(cwd, stores, None).await else {
        return;
    };
    for purl in replaced {
        // The purl's version is one another lock of the project lists.
        let used_elsewhere = gem_name_and_version(&purl).is_some_and(|(name, _)| {
            elsewhere.contains_key(name) && gem_versions_locked_instead(&elsewhere, &purl).is_none()
        });
        if used_elsewhere {
            continue;
        }
        if let Some(paths) = copies.get_mut(&purl) {
            paths.retain(|path| !in_store(path));
        }
    }
    copies.retain(|_, paths| !paths.is_empty());
}

/// Whether `copy` is the gem a `PATH` section with `remote` loads for the
/// project at `cwd`: the directory itself, or a directory directly below
/// it. Bundler's path source globs `{,*,*/*}.gemspec` under the remote,
/// and a gem's root is the directory of its gemspec. Compared as resolved
/// paths.
async fn is_path_source_copy(cwd: &Path, remote: &str, copy: &Path) -> bool {
    if remote.is_empty() {
        return false;
    }
    let source = cwd.join(remote);
    let (Ok(source), Ok(copy)) = (
        tokio::fs::canonicalize(&source).await,
        tokio::fs::canonicalize(copy).await,
    ) else {
        return false;
    };
    copy.ancestors().take(2).any(|dir| dir == source)
}

/// Drop the installed copies of each gem the Bundler lock of the project
/// at `cwd` takes from a `GIT` or `PATH` section ([`gem_checkout_sources`]):
/// Bundler loads the checkout or the directory instead. A copy that is the
/// `PATH` source itself stays ([`is_path_source_copy`]). A purl left with
/// no copy is dropped.
///
/// The gems of `disclosed` keep their copies. Only `vex` names any: the
/// gems it attests as vendored, whose leftover copy in a gem home it
/// discloses (#2076). Every other caller passes none, a vendored gem
/// included: Bundler loads that gem from its `.socket/vendor` path, and
/// `apply` skips a gem the vendor ledger lists before it looks at copies.
async fn drop_registry_copies_of_checkout_gems(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    cwd: &Path,
    disclosed: &HashSet<PurlKey>,
) {
    let checkouts = gem_checkout_sources(cwd).await;
    let from_checkout = |purl: &str| gem_name(purl).and_then(|name| checkouts.get(name));
    for (purl, paths) in copies.iter_mut() {
        let Some(source) = from_checkout(purl) else {
            continue;
        };
        if disclosed.contains(&PurlKey::new(purl)) {
            continue;
        }
        let mut loaded = Vec::new();
        if source.section == "PATH" {
            for path in paths.drain(..) {
                if is_path_source_copy(cwd, &source.remote, &path).await {
                    loaded.push(path);
                }
            }
        }
        *paths = loaded;
    }
    copies.retain(|_, paths| !paths.is_empty());
}

/// Drop the gem copies Bundler never loads for a local project. Three
/// kinds:
///
/// - an installed copy of a gem the project's lock takes from a `GIT` or
///   `PATH` section ([`drop_registry_copies_of_checkout_gems`]). The copy
///   is a registry release `bundle install` left behind when the Gemfile
///   moved the gem to that source, or another project's: patching or
///   attesting it would vouch for code the project does not run (#2560,
///   the gem twin of #506);
/// - a copy in the project's own Bundler path of a version the lock moved
///   off ([`drop_store_copies_of_replaced_versions`], #2565);
/// - a copy in a `gem env` home (the system gems, an rbenv or asdf home,
///   `~/.gem`) while the project installs into an explicit or deployment
///   `path`, or in the gem home an env `BUNDLE_PATH` names while the app
///   config's `path` shadows it (#2531)
///   (`RubyCrawler::bundler_unused_system_gem_homes`). Bundler
///   fetches every non-default gem into that path, so such a copy belongs
///   to other projects on the machine: patching it would change their code
///   and nothing this project runs (#2313), and an unpatched one must not
///   block an attestation (#1098). Default gems stay, and so does Bundler
///   itself: Bundler loads those from the gem home they are installed in
///   under any path.
///
/// A purl left with no copy is dropped: the gem is not installed for this
/// project. The commands that patch, attest or select a patch call this;
/// rollback and remove restore a copy an earlier release patched, and use
/// it to tell that copy from one nothing touched.
pub(crate) async fn retain_bundler_loaded_gem_copies(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    options: &CrawlerOptions,
) {
    retain_bundler_loaded_gem_copies_disclosing(copies, options, &HashSet::new()).await;
}

/// [`retain_bundler_loaded_gem_copies`], keeping the registry copies of
/// the gems of `disclosed` that the lock takes from a `GIT` or `PATH`
/// section ([`drop_registry_copies_of_checkout_gems`]). For `vex`.
async fn retain_bundler_loaded_gem_copies_disclosing(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    options: &CrawlerOptions,
    disclosed: &HashSet<PurlKey>,
) {
    let is_gem = |purl: &str| Ecosystem::from_purl(purl) == Some(Ecosystem::Gem);
    // The gem named `bundler` itself: `bundler-audit` and `bundler-2fa`
    // are other gems.
    let is_bundler = |purl: &str| gem_name(purl) == Some("bundler");
    if options.global || options.global_prefix.is_some() || !copies.keys().any(|p| is_gem(p)) {
        return;
    }
    drop_registry_copies_of_checkout_gems(copies, &options.cwd, disclosed).await;
    if !copies.keys().any(|p| is_gem(p)) {
        return;
    }
    let discovery = RubyCrawler::discover_bundle_stores(&options.cwd).await;
    let stores = discovery.stores;
    let shadowed = discovery.shadowed_env_stores;
    drop_store_copies_of_replaced_versions(copies, &options.cwd, &stores, disclosed).await;
    if !copies.keys().any(|p| is_gem(p)) {
        return;
    }
    // Any other copy in one of the project's own Bundler stores is loaded.
    // With every copy there (a populated `vendor/bundle`, where the crawler
    // never asked `gem env` either) there is no home to ask it for.
    let in_store = |path: &PathBuf| stores.iter().any(|store| path.starts_with(store));
    if copies
        .iter()
        .filter(|(purl, _)| is_gem(purl))
        .all(|(_, paths)| paths.iter().all(in_store))
    {
        return;
    }
    // A copy outside the stores is in a `gem env` home, or in an env
    // `BUNDLE_PATH` home the app config's `path` shadows (#2531). With
    // every such copy in a shadowed home, that list is the whole answer
    // and `gem env` is not asked.
    let in_shadowed = |path: &PathBuf| shadowed.iter().any(|home| path.starts_with(home));
    let unused = if copies
        .iter()
        .filter(|(purl, _)| is_gem(purl))
        .all(|(_, paths)| paths.iter().all(|path| in_store(path) || in_shadowed(path)))
    {
        shadowed.clone()
    } else {
        RubyCrawler.bundler_unused_system_gem_homes(options).await
    };
    if unused.is_empty() {
        return;
    }
    for (purl, paths) in copies.iter_mut().filter(|(purl, _)| is_gem(purl)) {
        // Bundler is never installed into a project's `path`: the one that
        // runs is loaded from the gem home it was installed into, with its
        // spec outside `specifications/default/`. Which version runs is not
        // decided here (the lock's `BUNDLED WITH`, `BUNDLER_VERSION` and
        // Bundler's own switch to the locked version all have a say), so
        // every installed version stays.
        if is_bundler(purl) {
            continue;
        }
        paths.retain(|path| {
            !unused.iter().any(|home| path.starts_with(home))
                || socket_patch_core::crawlers::ruby_crawler::is_default_gem_copy(path)
        });
    }
    copies.retain(|_, paths| !paths.is_empty());
}

/// The gems of `crawled` (a purl and the copy of it a crawl found) that
/// agent `apply` has no copy to write for: every installed copy is one
/// Bundler never loads for the project
/// ([`retain_bundler_loaded_gem_copies`]). For an agent-mode `scan` or
/// `get`, to which such a gem is not installed: selecting its patch would
/// record one the apply step has nowhere to write (#2313). A crawl reports
/// one copy per gem, so a gem that copy rules out is looked up again the
/// way `apply` looks it up: another gem home may hold it as a default gem.
pub(crate) async fn gems_apply_never_writes(
    crawled: impl IntoIterator<Item = (String, PathBuf)>,
    options: &CrawlerOptions,
) -> HashSet<String> {
    let mut copies: HashMap<String, Vec<PathBuf>> = crawled
        .into_iter()
        .filter(|(purl, _)| Ecosystem::from_purl(purl) == Some(Ecosystem::Gem))
        .map(|(purl, path)| (purl, vec![path]))
        .collect();
    let crawled: Vec<String> = copies.keys().cloned().collect();
    boxed(|| retain_bundler_loaded_gem_copies(&mut copies, options)).await;
    let ruled_out: Vec<String> = crawled
        .into_iter()
        .filter(|purl| !copies.contains_key(purl))
        .collect();
    if ruled_out.is_empty() {
        return HashSet::new();
    }
    let written: HashSet<PurlKey> =
        find_all_packages_for_purls(&partition_purls(&ruled_out, None), options, true)
            .await
            .keys()
            .map(|purl| PurlKey::new(purl))
            .collect();
    ruled_out
        .into_iter()
        .filter(|purl| !written.contains(&PurlKey::new(purl)))
        .collect()
}

/// Multi-copy variant of `find_packages_for_rollback` (qualified-aware
/// merge). Used by `rollback`, which restores every physical copy.
pub async fn find_all_packages_for_rollback(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
) -> HashMap<String, Vec<PathBuf>> {
    find_all_packages_for_rollback_reusing(partitioned, options, silent, None).await
}

/// [`find_all_packages_for_rollback`], taking the npm `node_modules` roots
/// from `prior` as [`find_packages_for_rollback_reusing`] does. An npm purl
/// with no copy can still be reached through a workspace member's alias
/// link (#1494), as for apply.
pub async fn find_all_packages_for_rollback_reusing(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
    prior: Option<&NpmCrawlSnapshot>,
) -> HashMap<String, Vec<PathBuf>> {
    dispatch_find_with_npm_links(
        partitioned,
        options,
        silent,
        merge_qualified,
        prior,
        NpmLinks::ForUnresolved,
        CargoMirrors::Patched,
    )
    .await
}

/// The install paths that reach each purl, for `scan`'s and `rollback`'s
/// path targets: [`find_all_packages_for_rollback_reusing`]'s copies plus
/// every matching npm root link, not only those of purls with no copy
/// (#1266). The result is for path matching only: it can name one
/// physical copy more than once.
pub async fn find_package_paths_for_path_scope(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
    prior: Option<&NpmCrawlSnapshot>,
) -> HashMap<String, Vec<PathBuf>> {
    dispatch_find_with_npm_links(
        partitioned,
        options,
        silent,
        merge_qualified,
        prior,
        NpmLinks::All,
        CargoMirrors::Patched,
    )
    .await
}

/// Which npm root links [`dispatch_find_with_npm_links`] adds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NpmLinks {
    /// Every link to a purl asked for: path scoping matches by install
    /// path, so each spelling counts.
    All,
    /// Only links to purls the resolver found no copy of. The commands
    /// that act per copy already reach every store peer variant of a
    /// found copy through the apply engine's fan-out, so a link to one
    /// would be a second visit (#633); and a link into first-party source
    /// beside a found registry copy must not turn into a refusal.
    ForUnresolved,
}

/// [`dispatch_find`]'s copies, plus each npm package link directly in a
/// `node_modules` root (scoped ones one level down) whose target's
/// `package.json` names one of the npm purls asked for (see [`NpmLinks`]
/// for which), after the copies.
///
/// The crawler records a plain-name link at its own path
/// (`packages/a/node_modules/ms`), but never an alias link
/// (`packages/a/node_modules/lp -> …/.pnpm/left-pad@1.3.0/node_modules/left-pad`):
/// links are not physical copies, and the resolver must see each copy
/// once (#856). Yet pnpm's isolated linker, vlt and npm's
/// `install-strategy=linked` reach a workspace member's ALIAS dependency
/// only through such a link. Path scoping needs it to select the member
/// (#1266), and a run from inside the member, whose `node_modules` is the
/// only root, has no other route to the copy at all (#1494). A link is
/// matched by its target's own identity, not against the crawled copies,
/// so a link to a store peer variant the crawl skipped still counts, and
/// the cost is one pass over the root links however many purls are asked
/// for (none when every purl already has a copy and only the unresolved
/// ones' links are wanted).
async fn dispatch_find_with_npm_links(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
    variant_merge: MergeFn,
    prior: Option<&NpmCrawlSnapshot>,
    links: NpmLinks,
    cargo_mirrors: CargoMirrors,
) -> HashMap<String, Vec<PathBuf>> {
    let mut wanted: HashMap<PurlKey, Vec<String>> = HashMap::new();
    for purl in partitioned.get(&Ecosystem::Npm).into_iter().flatten() {
        wanted
            .entry(PurlKey::new(purl))
            .or_default()
            .push(purl.clone());
    }
    let npm_roots = match prior.and_then(|p| p.roots_for(options)) {
        _ if wanted.is_empty() => None,
        Some(roots) => Some(roots.to_vec()),
        None => NpmCrawler::for_options(options)
            .get_node_modules_paths(options)
            .await
            .ok(),
    };
    let mut found = dispatch_find(
        partitioned,
        options,
        silent,
        variant_merge,
        npm_roots.as_deref(),
        cargo_mirrors,
    )
    .await;
    let Some(roots) = npm_roots else {
        return found;
    };
    if links == NpmLinks::ForUnresolved {
        let resolved = |purl: &String| found.get(purl).is_some_and(|paths| !paths.is_empty());
        wanted.retain(|_, purls| {
            purls.retain(|purl| !resolved(purl));
            !purls.is_empty()
        });
        if wanted.is_empty() {
            return found;
        }
    }
    // A failed enumeration only loses the extra links; the copies stand.
    let links = tokio::task::spawn_blocking(move || npm_links_to(&wanted, &roots))
        .await
        .unwrap_or_default();
    for (purl, link) in links {
        let paths = found.entry(purl).or_default();
        if !paths.contains(&link) {
            paths.push(link);
        }
    }
    found
}

/// Every package link directly in one of `roots` (scoped ones one level
/// down) whose target directory's `package.json` `name@version` is a key
/// of `wanted`, paired with each purl spelling that key stands for.
fn npm_links_to(
    wanted: &HashMap<PurlKey, Vec<String>>,
    roots: &[PathBuf],
) -> Vec<(String, PathBuf)> {
    let entries = |dir: &Path| -> Vec<(String, PathBuf, std::fs::FileType)> {
        let Ok(read) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        read.filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let file_type = e.file_type().ok()?;
                (!name.starts_with('.')).then(|| (name, e.path(), file_type))
            })
            .collect()
    };
    let identity = |link: &Path| -> Option<PurlKey> {
        let target = std::fs::canonicalize(link).ok()?;
        let text =
            socket_patch_core::utils::fs::read_regular_to_string_sync(&target.join("package.json"))
                .ok()?;
        let pkg: serde_json::Value =
            serde_json::from_str(socket_patch_core::formats::text::strip_bom(&text)).ok()?;
        let name = pkg.get("name")?.as_str()?;
        let version = pkg.get("version")?.as_str()?;
        if name.is_empty() || version.is_empty() {
            return None;
        }
        let (namespace, leaf) = parse_package_name(name);
        Some(PurlKey::new(&build_npm_purl(
            namespace.as_deref(),
            &leaf,
            version,
        )))
    };
    let mut out = Vec::new();
    for root in roots {
        let mut links = Vec::new();
        for (name, path, file_type) in entries(root) {
            if name.starts_with('@') && file_type.is_dir() {
                links.extend(
                    entries(&path)
                        .into_iter()
                        .filter(|(_, _, ft)| ft.is_symlink())
                        .map(|(_, p, _)| p),
                );
            } else if file_type.is_symlink() {
                links.push(path);
            }
        }
        for link in links {
            let Some(key) = identity(&link) else {
                continue;
            };
            for purl in wanted.get(&key).into_iter().flatten() {
                out.push((purl.clone(), link.clone()));
            }
        }
    }
    out
}

/// Qualified-aware PURL resolution for rollback, vendor, repair and
/// narrow-release lookups: remaps qualified PURLs (PyPI `?artifact_id=`,
/// RubyGems `?platform=`, Maven `?classifier=&ext=`) to the base PURL the
/// crawler found, keyed back by the caller's qualified spelling. Returns one
/// representative copy per PURL. (Its base-keyed twin,
/// `collapse_to_first(find_all_packages_for_purls(..))`, has no production
/// caller: manifest and ledger keys are qualified for the release-variant
/// ecosystems, and a base-keyed map never matched them — the in-file tests
/// pin that contrast.)
pub async fn find_packages_for_rollback(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
) -> HashMap<String, PathBuf> {
    find_packages_for_rollback_reusing(partitioned, options, silent, None).await
}

/// [`find_packages_for_rollback`], taking the npm `node_modules` roots from
/// `prior` (a crawl of the same options earlier in this process, over a
/// tree nothing has touched since) instead of walking the tree for them
/// again. Only the root discovery is reused: each root is still searched
/// by `find_by_purls`, so copy choice and order are unchanged. A snapshot
/// taken with other options is ignored. An npm purl with no copy can still
/// be reached through a workspace member's alias link (#1494).
pub async fn find_packages_for_rollback_reusing(
    partitioned: &HashMap<Ecosystem, Vec<String>>,
    options: &CrawlerOptions,
    silent: bool,
    prior: Option<&NpmCrawlSnapshot>,
) -> HashMap<String, PathBuf> {
    collapse_to_first(
        dispatch_find_with_npm_links(
            partitioned,
            options,
            silent,
            merge_qualified,
            prior,
            NpmLinks::ForUnresolved,
            CargoMirrors::Patched,
        )
        .await,
    )
}

/// The npm half of one [`crawl_ecosystems_with_npm`] run: the packages
/// the npm crawler found (its whole output, in crawl order) and the
/// `node_modules` roots it walked, with the options they were taken with.
/// Handed from `scan`'s crawl to its vendor step so the vendor engine does
/// not walk the same untouched tree again ([`npm_paths_by_identity_in`],
/// [`find_packages_for_rollback_reusing`]).
#[derive(Debug, Clone)]
pub struct NpmCrawlSnapshot {
    cwd: PathBuf,
    global: bool,
    global_prefix: Option<PathBuf>,
    roots: Vec<PathBuf>,
    packages: Vec<CrawledPackage>,
}

impl NpmCrawlSnapshot {
    /// The `node_modules` roots the crawl walked.
    pub(crate) fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Whether this snapshot was crawled with exactly `options`.
    pub(crate) fn taken_with(&self, options: &CrawlerOptions) -> bool {
        // Destructured, not field-by-field: a new crawler option that
        // changes what the crawler walks has to be answered here, and the
        // compiler is what asks. Everything this snapshot stands in for
        // was crawled with these options and nothing else.
        let CrawlerOptions {
            cwd,
            global,
            global_prefix,
        } = options;
        self.cwd == *cwd && self.global == *global && self.global_prefix == *global_prefix
    }

    /// The crawled npm packages, when crawled with exactly `options`.
    pub(crate) fn packages_for(&self, options: &CrawlerOptions) -> Option<&[CrawledPackage]> {
        self.taken_with(options).then_some(self.packages.as_slice())
    }

    /// The `node_modules` roots the crawl walked — exactly what
    /// `NpmCrawler::get_node_modules_paths` returns for the same options and
    /// tree — when crawled with exactly `options`.
    pub(crate) fn roots_for(&self, options: &CrawlerOptions) -> Option<&[PathBuf]> {
        self.taken_with(options).then_some(self.roots.as_slice())
    }
}

/// [`RubyCrawler`] for [`dispatch_find`], returning every installed copy of
/// each gem in a gem home (the ruby-platform dir and each platform dir).
struct GemCopiesCrawler;

impl GemCopiesCrawler {
    async fn get_gem_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        RubyCrawler.get_gem_paths(options).await
    }

    async fn find_by_purls(
        &self,
        gem_path: &std::path::Path,
        purls: &[String],
    ) -> Result<HashMap<String, Vec<CrawledPackage>>, std::io::Error> {
        RubyCrawler.find_all_by_purls(gem_path, purls).await
    }
}

/// Merge all first copies together, then all second copies, and so on.
/// This preserves discovery order for each gem while looking up the
/// requested variants once per batch.
fn merge_each_copy(
    merge: MergeFn,
    out: &mut HashMap<String, Vec<PathBuf>>,
    purls: &[String],
    packages: HashMap<String, Vec<CrawledPackage>>,
) {
    let mut batches = Vec::new();
    for (purl, copies) in packages {
        for (i, pkg) in copies.into_iter().enumerate() {
            if i == batches.len() {
                batches.push(HashMap::new());
            }
            batches[i].insert(purl.clone(), pkg);
        }
    }
    for batch in batches {
        merge(out, purls, batch);
    }
}

/// [`NpmCrawler`] for [`dispatch_find`], answering its root discovery from
/// an earlier crawl's roots when it has them.
struct NpmRootsCrawler<'a> {
    roots: Option<&'a [PathBuf]>,
    /// The crawler for the run's options, carrying its read scope.
    crawler: NpmCrawler,
}

impl NpmRootsCrawler<'_> {
    async fn get_node_modules_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        match self.roots {
            Some(roots) => Ok(roots.to_vec()),
            None => self.crawler.get_node_modules_paths(options).await,
        }
    }

    async fn find_by_purls(
        &self,
        node_modules_path: &std::path::Path,
        purls: &[String],
    ) -> Result<HashMap<String, Vec<CrawledPackage>>, std::io::Error> {
        self.crawler.find_by_purls(node_modules_path, purls).await
    }
}

/// The installed copy of each npm purl in `purls`, found by its
/// `package.json` identity (a full npm crawl) instead of its install path.
/// An npm ALIAS dependency (`"lp": "npm:left-pad@1.3.0"`) reached through a
/// symlinked importer entry is one the name-keyed resolvers above never
/// take as a copy; callers use this as the last lookup before calling a
/// package missing (`vendor`, and `vex` for a purl nothing else found).
/// The crawl dedups by name@version, so this yields ONE copy per purl — the
/// first the crawl reaches — never every alias beside a normal install
/// (the core resolver's alias pass returns those). Keyed by the caller's spelling; a purl with no copy has no
/// entry. No crawl runs when `purls` is empty.
pub(crate) async fn npm_paths_by_identity(
    options: &CrawlerOptions,
    purls: &[&String],
) -> HashMap<String, Vec<PathBuf>> {
    if purls.is_empty() {
        return HashMap::new();
    }
    let installed = NpmCrawler::for_options(options).crawl_all(options).await;
    npm_paths_by_identity_in(&installed, purls)
}

/// [`npm_paths_by_identity`] over an npm crawl already in hand (the whole
/// output of `NpmCrawler::crawl_all` for the same options, over a tree
/// nothing has touched since) instead of crawling again.
pub(crate) fn npm_paths_by_identity_in(
    installed: &[CrawledPackage],
    purls: &[&String],
) -> HashMap<String, Vec<PathBuf>> {
    let mut out = HashMap::new();
    for purl in purls {
        let want = PurlKey::new(purl);
        let paths: Vec<PathBuf> = installed
            .iter()
            .filter(|pkg| PurlKey::new(&pkg.purl) == want)
            .map(|pkg| pkg.path.clone())
            .collect();
        if !paths.is_empty() {
            out.insert((*purl).clone(), paths);
        }
    }
    out
}

/// Resolve manifest PURLs to every installed on-disk copy (crawl order;
/// partition, build crawler options from the global args, dispatch). Uses
/// the rollback (qualified-aware) resolver, never a base-keyed collapse of
/// [`find_all_packages_for_purls`]: release-variant ecosystems (PyPI /
/// RubyGems / Maven) key the manifest by *qualified* PURLs
/// (`?artifact_id=`, `?platform=`, `?classifier=&ext=`), but the crawler
/// only knows the *base* PURL. A base-keyed result map would make every
/// qualified manifest lookup miss, so every PyPI/Gem/Maven
/// patch would silently resolve as `package_not_found`. The rollback
/// variant fans each base path back out to every qualified manifest PURL
/// — the same mapping the manifest was written with (`get` uses the same
/// resolver). `vex` hashes every copy of a manifest purl and of a hosted
/// one from this one lookup; npm copies include their store variants.
///
/// With `prior`, the npm `node_modules` roots come
/// from it (a crawl of the same options earlier in this process, over
/// a tree whose directories nothing has touched since) instead of walking
/// the tree for them again — the every-copy twin of
/// [`find_packages_for_rollback_reusing`]. Only the root discovery is
/// reused: each root is still searched by `find_by_purls`, so copy choice
/// and order are unchanged. A snapshot taken with other options is ignored.
/// An npm purl with no copy can still be reached through a workspace
/// member's alias link (#1494), so `apply --check` and `vex` see the copy
/// `apply` patched.
///
/// Read-only by contract (its one caller is `vex`), so it also searches the
/// gem stores under a refused out-of-tree `.bundle/config` path
/// (`RubyCrawler::verification_only_gem_paths`), which the write paths never
/// see.
pub async fn find_manifest_package_copies_reusing(
    purls: &[String],
    common: &GlobalArgs,
    quiet: bool,
    prior: Option<&NpmCrawlSnapshot>,
) -> HashMap<String, Vec<PathBuf>> {
    find_manifest_package_copies_judged(purls, common, quiet, prior, &HashSet::new())
        .await
        .0
}

/// [`find_manifest_package_copies_reusing`], with the judgement of the npm
/// stores' live entries that its copies went through. A caller that
/// resolves more copies of the same tree (`vex`'s hosted lookup) filters
/// them by it, so the two lookups agree on every store entry.
///
/// `vendored_gems` are the gems the caller attests as vendored: a registry
/// copy of one that an earlier install left in a gem home stays in the
/// result, for the caller to disclose (#2076), though Bundler loads the
/// vendored path.
pub(crate) async fn find_manifest_package_copies_judged(
    purls: &[String],
    common: &GlobalArgs,
    quiet: bool,
    prior: Option<&NpmCrawlSnapshot>,
    vendored_gems: &HashSet<PurlKey>,
) -> (HashMap<String, Vec<PathBuf>>, LiveStoreEntries) {
    let partitioned = partition_purls(purls, common.ecosystems.as_deref());
    let crawler_options = common.crawler_options();
    let mut copies = dispatch_find_with_npm_links(
        &partitioned,
        &crawler_options,
        quiet,
        merge_qualified,
        prior,
        NpmLinks::ForUnresolved,
        CargoMirrors::Built,
    )
    .await;
    // Only the registry copies of crates the lock takes from a registry
    // are ones the build consumes, as for `apply` (#506).
    retain_locked_cargo_copies(&mut copies, &crawler_options).await;
    // `apply` also writes every store variant of each npm copy (a pnpm peer
    // suffix, a Deno `_N` copy index, a vlt peer extra), so "every copy"
    // includes them (#603).
    copies = with_manifest_peer_variants(common.read_scope(), copies).await;
    // A Bun or pnpm store entry nothing links any more (Bun never prunes
    // `.bun`; pnpm keeps the entry an in-place install replaced) is no
    // copy the install loads, so the check skips it (#599, #2353). A pnpm
    // entry is judged by every link below the scanned project.
    // Rollback and remove, which resolve without this, still restore it.
    let mut live = LiveStoreEntries::new((!common.is_global()).then(|| common.cwd.clone()));
    live.retain_live_copies(
        copies
            .iter_mut()
            .filter(|(purl, _)| purl.starts_with("pkg:npm/"))
            .map(|(_, paths)| paths),
    )
    .await;
    // Only the gem copies Bundler loads for the project, as for `apply`.
    boxed(|| {
        retain_bundler_loaded_gem_copies_disclosing(&mut copies, &crawler_options, vendored_gems)
    })
    .await;
    copies.retain(|_, paths| !paths.is_empty());
    // Verification also READS a `.bundle/config` bundle path the crawler
    // refused as a write root (it resolves outside the project): bundler
    // installs into and loads from it, so a copy there must verify too —
    // skipping it would leave an unpatched gem looking "not installed",
    // which the hosted lockfile basis then attests (#709).
    if let Some(gem_purls) = partitioned.get(&Ecosystem::Gem) {
        let stores = RubyCrawler
            .verification_only_gem_paths(&crawler_options)
            .await;
        let bases = dedup_qualified_purls(gem_purls);
        for store in &stores {
            if let Ok(found) = RubyCrawler.find_all_by_purls(store, &bases).await {
                merge_each_copy(merge_qualified, &mut copies, gem_purls, found);
            }
        }
        // A copy there of a gem the lock takes from a `GIT` or `PATH`
        // section, or of a version the lock moved off, is no more loaded
        // than one in a store `apply` writes.
        if !stores.is_empty() {
            drop_registry_copies_of_checkout_gems(&mut copies, &crawler_options.cwd, vendored_gems)
                .await;
            drop_store_copies_of_replaced_versions(
                &mut copies,
                &crawler_options.cwd,
                &stores,
                vendored_gems,
            )
            .await;
        }
    }
    // The dir of a gem build whose gemspec is gone, beside a copy of the
    // version that the gem home does list, is no copy RubyGems or Bundler
    // loads, so an unpatched one must not block the attestation (#2087).
    // Rollback and remove, which resolve without this, still restore it.
    for (_, paths) in copies
        .iter_mut()
        .filter(|(purl, paths)| purl.starts_with("pkg:gem/") && paths.len() > 1)
    {
        *paths = socket_patch_core::crawlers::ruby_crawler::retain_loaded_gem_builds(
            std::mem::take(paths),
        )
        .await;
    }
    // Nor is a precompiled build beside the ruby gem in the project's own
    // Bundler path, where Bundler is certain to load the ruby gem (#2892).
    if !common.is_global() {
        boxed(|| drop_prebuilds_bundler_never_loads(&mut copies, &crawler_options, vendored_gems))
            .await;
    }
    copies.retain(|_, paths| !paths.is_empty());
    (copies, live)
}

/// Drop the precompiled copies (`<name>-<version>-<platform>`) of each gem
/// that Bundler loads as its ruby gem for the project, for a read-only
/// check of what the project runs. A hosted scan patches by this rule
/// ([`held_platform_builds`](crate::commands::gem_refresh::held_platform_builds)):
/// it leaves alone the prebuild `bundle install` kept from before the
/// project moved to the ruby platform. Counting that copy here withheld a
/// gem the scan patched in the only copy Bundler loads (#2892).
///
/// A check vouches for what it leaves out, so a prebuild goes only when
/// all of this holds, and stays on any doubt:
///
/// - Bundler is certain to load the ruby gem
///   ([`gems_loaded_as_ruby_gem`](socket_patch_core::crawlers::ruby_crawler::gems_loaded_as_ruby_gem)):
///   the lock names the gem as its ruby gem alone, and Bundler's
///   `force_ruby_platform` setting or one unconditional
///   `force_ruby_platform: true` on the gem forces the ruby platform;
/// - the ruby gem is installed in the same gem home. With a prebuild
///   alone nothing shows what the project loads, and without it the gem
///   would look "not installed", which a hosted pin then attests;
/// - the copy is in a Bundler path of the project's own
///   ([`BundlerGemHome::project_local`](socket_patch_core::crawlers::ruby_crawler::BundlerGemHome)):
///   a store below the project, or the `.bundle/config` path outside
///   it, that is not also a `GEM_HOME` / `GEM_PATH` home. A gem home
///   that plain RubyGems and other projects load from keeps every copy,
///   as the contract counts them (#1092);
/// - no standalone bundle's `bundler/setup.rb` names the copy: that file
///   loads a gem by path, whatever Bundler would pick;
/// - no other Bundler lock of the project lists the gem at that version
///   ([`other_gem_lock_versions`]): a run under that gemfile may load the
///   prebuild from the same path. Every copy stays when those locks
///   could not all be read.
///
/// Such a prebuild leaves every purl of the gem but the one that names
/// its own platform (`?platform=x86_64-linux` for
/// `<name>-<version>-x86_64-linux[-gnu]`): the record of a platform gem
/// is judged by that build's copy. A gem with a purl in `disclosed` (the
/// ones `vex` attests as vendored) keeps every copy, for the caller to
/// disclose. Rollback and remove, which resolve without this, still
/// restore a prebuild an earlier release patched.
async fn drop_prebuilds_bundler_never_loads(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    options: &CrawlerOptions,
    disclosed: &HashSet<PurlKey>,
) {
    use socket_patch_core::crawlers::ruby_crawler::{
        bundler_gem_homes_from, gems_loaded_as_ruby_gem, standalone_bundle_may_load,
    };
    use socket_patch_core::formats::gem::GemBuild;
    use socket_patch_core::utils::purl::gem_platform_qualifier;

    /// One gem version: its ruby build, the purls that name a build of
    /// it, and the builds installed beside its ruby gem in one home.
    struct Gem {
        ruby: GemBuild,
        purls: Vec<String>,
        prebuilds: Vec<PathBuf>,
    }
    let cwd = &options.cwd;
    let mut gems: std::collections::BTreeMap<String, Gem> = Default::default();
    for (purl, paths) in copies.iter() {
        let Some(ruby) = GemBuild::ruby(purl) else {
            continue;
        };
        let beside_ruby = |path: &&PathBuf| {
            path.file_name().and_then(|leaf| leaf.to_str()) != Some(ruby.leaf.as_str())
                && path
                    .parent()
                    .is_some_and(|gems| paths.contains(&gems.join(&ruby.leaf)))
        };
        let prebuilds: Vec<PathBuf> = paths.iter().filter(beside_ruby).cloned().collect();
        let gem = gems
            .entry(strip_purl_qualifiers(purl).to_string())
            .or_insert(Gem {
                ruby,
                purls: Vec::new(),
                prebuilds: Vec::new(),
            });
        gem.purls.push(purl.clone());
        gem.prebuilds.extend(prebuilds);
    }
    gems.retain(|_, gem| {
        gem.prebuilds.sort();
        gem.prebuilds.dedup();
        !gem.prebuilds.is_empty()
            && !gem
                .purls
                .iter()
                .any(|purl| disclosed.contains(&PurlKey::new(purl)))
    });
    if gems.is_empty() {
        return;
    }
    let bases: Vec<String> = gems.keys().cloned().collect();
    let loads = gems_loaded_as_ruby_gem(cwd, &bases).await;
    let Some(lock) = loads.lock.filter(|_| loads.ruby.contains(&true)) else {
        return;
    };
    // The Bundler paths of the project's own that RubyGems does not
    // also load from by itself.
    let stores = RubyCrawler::discover_bundle_stores(cwd).await.stores;
    let config_stores = RubyCrawler.verification_only_gem_paths(options).await;
    let rubygems_homes: Vec<PathBuf> = ["GEM_HOME", "GEM_PATH"]
        .iter()
        .filter_map(std::env::var_os)
        .flat_map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
        .collect();
    let own_stores: Vec<PathBuf> = bundler_gem_homes_from(cwd, &stores, &config_stores, &[])
        .into_iter()
        .filter(|home| home.project_local && !is_rubygems_home(&home.gems_dir, &rubygems_homes))
        .map(|home| home.gems_dir)
        .collect();
    if own_stores.is_empty() {
        return;
    }
    let all_stores: Vec<PathBuf> = stores.iter().chain(&config_stores).cloned().collect();
    let Some(elsewhere) = other_gem_lock_versions(cwd, &all_stores, Some(&cwd.join(lock))).await
    else {
        return;
    };
    for ((base, gem), loads_ruby) in gems.into_iter().zip(loads.ruby) {
        let listed_elsewhere = gem_name(&base).is_some_and(|name| {
            elsewhere.contains_key(name) && gem_versions_locked_instead(&elsewhere, &base).is_none()
        });
        if !loads_ruby || listed_elsewhere {
            continue;
        }
        let mut unloaded = Vec::new();
        for path in gem.prebuilds {
            if own_stores.iter().any(|store| path.starts_with(store))
                && !standalone_bundle_may_load(&path).await
            {
                unloaded.push(path);
            }
        }
        // Whether `path` is the build the platform gem purl names. The
        // dir of a Linux build may spell the platform with or without
        // its `-gnu` suffix.
        let own_build = |purl: &str, path: &Path| {
            let dir_platform = path
                .file_name()
                .and_then(|leaf| leaf.to_str())
                .and_then(|leaf| leaf.strip_prefix(gem.ruby.leaf.as_str()))
                .and_then(|rest| rest.strip_prefix('-'));
            match (gem_platform_qualifier(purl), dir_platform) {
                (Some(named), Some(dir)) => {
                    named == dir
                        || dir
                            .strip_prefix(named)
                            .is_some_and(|more| more.starts_with('-'))
                        || named
                            .strip_prefix(dir)
                            .is_some_and(|more| more.starts_with('-'))
                }
                _ => false,
            }
        };
        for purl in &gem.purls {
            if let Some(paths) = copies.get_mut(purl) {
                paths.retain(|path| !unloaded.contains(path) || own_build(purl, path));
            }
        }
    }
}

/// Whether `gems_dir` (a gem home's `gems/` dir) belongs to one of
/// `homes`, the gem homes `GEM_HOME` and `GEM_PATH` name. Compared as
/// resolved paths, so a home reached through a symlink, a `..` or
/// another spelling is still the same home. A side that cannot be
/// resolved (it does not exist) is compared as an absolute path.
fn is_rubygems_home(gems_dir: &Path, homes: &[PathBuf]) -> bool {
    let resolved = |path: &Path| {
        std::fs::canonicalize(path)
            .or_else(|_| std::path::absolute(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let gems_dir = resolved(gems_dir);
    homes
        .iter()
        .any(|home| resolved(&home.join("gems")) == gems_dir)
}

// ── JVM copies ──────────────────────────────────────────────────────────

/// What the Maven join sites (apply, rollback, vex) need to know about the
/// run's JVM caches, resolved once per run: which copies a build consumes,
/// which are read-only, and whether the build verifies its dependencies.
#[derive(Debug, Clone)]
pub(crate) struct JvmScope {
    pub env: socket_patch_core::crawlers::maven_crawler::JvmEnv,
    /// The local Gradle build's `m2_gate` (local mode only; `None` in a
    /// global run, where every cache counts).
    pub gate: Option<socket_patch_core::crawlers::maven_crawler::M2Gate>,
    /// `gradle/verification-metadata.xml` of the cwd's build (or the
    /// ancestor build it belongs to), local mode only.
    pub verification_metadata: Option<PathBuf>,
}

/// The installed copies of one Maven purl, split by how a build reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MavenCopies {
    /// Writable copies some build consumes: `~/.m2` version dirs (unless
    /// ignored) and Gradle user-home version dirs, in lookup order.
    pub consumed: Vec<PathBuf>,
    /// Copies in the read-only Gradle cache (`GRADLE_RO_DEP_CACHE`): read
    /// by Gradle, never written.
    pub read_only: Vec<PathBuf>,
    /// `~/.m2` copies a Gradle-only build never reads (no `mavenLocal()`).
    /// A Coursier or Ivy copy (sbt, Mill, scala-cli) is never one: the
    /// `mavenLocal()` gate is about `~/.m2` alone.
    pub m2_ignored: Vec<PathBuf>,
}

impl JvmScope {
    /// The scope of a run with `common`'s flags, over the process
    /// environment.
    pub(crate) async fn of(common: &GlobalArgs) -> Self {
        use socket_patch_core::crawlers::gradle_cache;
        use socket_patch_core::crawlers::maven_crawler::{m2_gate, JvmEnv};
        if common.is_global() {
            return Self {
                env: JvmEnv::from_process(),
                gate: None,
                verification_metadata: None,
            };
        }
        // A project run: its `.mvn/maven.config` can name the repository.
        let env = JvmEnv::for_project(&common.cwd);
        let cwd = common.cwd.clone();
        let probe_env = env.clone();
        let probe = move || {
            let gate = m2_gate(&cwd, &probe_env);
            // A global run returned above: this is a project run.
            let metadata = gradle_cache::build_roots(
                socket_patch_core::utils::repo_root::ReadScope::Workspace,
                &cwd,
            )
            .into_iter()
            .map(|root| root.join("gradle").join("verification-metadata.xml"))
            .find(|p| p.is_file());
            (gate, metadata)
        };
        // Script reads and stats: off the async workers.
        let (gate, verification_metadata) = tokio::task::spawn_blocking(probe)
            .await
            .expect("JVM scope probe panicked");
        Self {
            env,
            gate: Some(gate),
            verification_metadata,
        }
    }

    /// Whether a build of this run reads `~/.m2` (always, except a local
    /// Gradle-only build that never declares `mavenLocal()`).
    pub(crate) fn m2_consumed(&self) -> bool {
        use socket_patch_core::crawlers::maven_crawler::M2Gate;
        self.gate.as_ref() != Some(&M2Gate::Ignored)
    }

    /// Whether `path` lies in the read-only Gradle cache.
    pub(crate) fn is_read_only(&self, path: &std::path::Path) -> bool {
        self.env
            .gradle
            .as_ref()
            .and_then(|h| h.ro_files21.as_deref())
            .is_some_and(|ro| path.starts_with(ro))
    }

    /// Split the copies the resolver found for one purl.
    pub(crate) fn split(&self, paths: &[PathBuf]) -> MavenCopies {
        let mut out = MavenCopies::default();
        for path in paths {
            if self.is_read_only(path) {
                out.read_only.push(path.clone());
            } else if self
                .env
                .m2_repo
                .as_ref()
                .is_some_and(|m2| path.starts_with(m2))
                && !self.m2_consumed()
            {
                out.m2_ignored.push(path.clone());
            } else {
                out.consumed.push(path.clone());
            }
        }
        out
    }
}

/// Box the future `make` returns, constructing it inside this (non-async)
/// frame so the caller's poll frame only ever holds the pointer.
///
/// `Box::pin(big(..))` written in an async fn builds the future as a
/// temporary in that fn's poll frame first, and a debug build keeps the
/// room for it. Here the temporary is in a frame that is gone before
/// anything is polled: never inlined, or it would be the caller's again.
///
/// The core crate has the same helper for the patch engines
/// (`patch::apply::boxed`), with a `Send` bound this one does not need;
/// keep the two in step.
#[inline(never)]
pub(crate) fn boxed<'a, T, F, Fut>(
    make: F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T> + 'a,
{
    Box::pin(make())
}

/// Evidence collected alongside the packages. In particular, a batch
/// lookup must know if the Cargo cache was scoped to this project's lock.
pub(crate) struct CrawlNotes {
    pub skipped_bundle_config_path: Option<String>,
    pub lockless_cargo: Option<socket_patch_core::crawlers::LocklessCargo>,
}

/// Crawl the ecosystems and return all packages, per-ecosystem counts and
/// the gem crawl's refused config-sourced `BUNDLE_PATH`
/// (`BundleStoreDiscovery::skipped_config_path`, local mode only) —
/// recovered from the crawl that hit it, so callers surfacing the advisory
/// never probe the Bundler roots a second time.
///
/// Restricted to the ecosystems `only` names
/// (`--ecosystems` spellings; `None` crawls every one). A crawler that is
/// not selected never runs: it contributes no packages and no `counts`
/// entry. Each crawler reports only its own ecosystem's purls, so the
/// selected ecosystems' packages, their order and their counts are exactly
/// the full crawl's.
///
/// Every command that crawls keeps something more: `scan` the npm half
/// ([`crawl_ecosystems_with_npm`]), `get` and `show` every installed Python
/// package ([`crawl_ecosystems_for_name`]). This plain form is the tests'.
#[cfg(test)]
pub async fn crawl_ecosystems(
    options: &CrawlerOptions,
    only: Option<&[String]>,
) -> (
    Vec<CrawledPackage>,
    HashMap<Ecosystem, usize>,
    Option<String>,
) {
    let (packages, counts, notes, _) = crawl_every_ecosystem(options, only, true).await;
    (packages, counts, notes.skipped_bundle_config_path)
}

/// [`crawl_ecosystems`] for resolving a package the user named
/// (`get <name>`, `show <name>`). A Python project with no environment of its own is
/// crawled for every package installed where it installs
/// (`PythonCrawler::crawl_all_installed`), not only the ones it declares:
/// the name says the package is wanted, as its PURL would.
pub async fn crawl_ecosystems_for_name(
    options: &CrawlerOptions,
    only: Option<&[String]>,
) -> (
    Vec<CrawledPackage>,
    HashMap<Ecosystem, usize>,
    Option<String>,
) {
    let (packages, counts, notes, _) = crawl_every_ecosystem(options, only, false).await;
    (packages, counts, notes.skipped_bundle_config_path)
}

/// [`crawl_ecosystems`], also handing back the `node_modules` roots the
/// npm crawl walked (exactly [`NpmCrawler::get_node_modules_paths`]'s
/// answer for the same options and tree), so a caller that needs them
/// right after the crawl does not walk the tree a second time. `None` when
/// `only` leaves npm out.
pub(crate) async fn crawl_ecosystems_with_npm_roots(
    options: &CrawlerOptions,
    only: Option<&[String]>,
) -> (
    Vec<CrawledPackage>,
    HashMap<Ecosystem, usize>,
    CrawlNotes,
    Option<Vec<PathBuf>>,
) {
    let (packages, counts, notes, npm_roots) = crawl_every_ecosystem(options, only, true).await;
    let npm_roots = counts.contains_key(&Ecosystem::Npm).then_some(npm_roots);
    (packages, counts, notes, npm_roots)
}

/// [`crawl_ecosystems`], also handing back the npm half of the crawl as
/// an [`NpmCrawlSnapshot`] (its packages are the leading `counts[Npm]`
/// entries of the package list).
#[cfg(test)]
pub async fn crawl_all_ecosystems_with_npm(
    options: &CrawlerOptions,
) -> (
    Vec<CrawledPackage>,
    HashMap<Ecosystem, usize>,
    Option<String>,
    NpmCrawlSnapshot,
) {
    let (packages, counts, notes, snapshot) = crawl_ecosystems_with_npm(options, None).await;
    let snapshot = snapshot.expect("a crawl of every ecosystem crawls npm");
    (packages, counts, notes.skipped_bundle_config_path, snapshot)
}

/// [`crawl_ecosystems`], also handing back the npm half of the crawl as an
/// [`NpmCrawlSnapshot`] — `None` when `only` leaves npm out, so nothing
/// mistakes the skipped crawl for an empty `node_modules`.
pub async fn crawl_ecosystems_with_npm(
    options: &CrawlerOptions,
    only: Option<&[String]>,
) -> (
    Vec<CrawledPackage>,
    HashMap<Ecosystem, usize>,
    CrawlNotes,
    Option<NpmCrawlSnapshot>,
) {
    let (packages, counts, notes, npm_roots) = crawl_every_ecosystem(options, only, true).await;
    let snapshot = counts
        .get(&Ecosystem::Npm)
        .map(|&npm_count| NpmCrawlSnapshot {
            cwd: options.cwd.clone(),
            global: options.global,
            global_prefix: options.global_prefix.clone(),
            roots: npm_roots,
            packages: packages[..npm_count].to_vec(),
        });
    (packages, counts, notes, snapshot)
}

/// Whether a crawl limited to `only` visits `eco` (`None`: every one).
fn crawl_selects(only: Option<&[String]>, eco: Ecosystem) -> bool {
    only.is_none_or(|list| list.iter().any(|name| name == eco.cli_name()))
}

/// The install directories a project crawl of `options` reads for each of
/// `ecosystems` (npm, PyPI, RubyGems and Composer; the others resolve
/// none here): every `node_modules` at and below `--cwd`, the Python
/// environments, the gem homes and the Composer vendor directory.
pub(crate) async fn crawled_install_roots(
    options: &CrawlerOptions,
    ecosystems: &HashSet<Ecosystem>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if ecosystems.contains(&Ecosystem::Npm) {
        roots.extend(
            NpmCrawler::for_options(options)
                .get_node_modules_paths(options)
                .await
                .unwrap_or_default(),
        );
    }
    if ecosystems.contains(&Ecosystem::Pypi) {
        roots.extend(
            PythonCrawler::new()
                .get_site_packages_paths(options)
                .await
                .unwrap_or_default(),
        );
    }
    if ecosystems.contains(&Ecosystem::Gem) {
        roots.extend(RubyCrawler.get_gem_paths(options).await.unwrap_or_default());
    }
    if ecosystems.contains(&Ecosystem::Composer) {
        roots.extend(
            ComposerCrawler
                .get_vendor_paths(options)
                .await
                .unwrap_or_default(),
        );
    }
    roots
}

/// The install directories that hold the packages of the project at
/// `options.cwd` itself, for the ecosystems `only` selects: the ones a
/// crawl from a directory above has to read to cover that project.
///
/// * A directory inside the project: its `node_modules`, its Python
///   environments (`.venv`, `venv`, a manager's in-project env) and its
///   Composer vendor directory.
/// * Every gem home a crawl from it reads: its `vendor/bundle`, or the
///   user-wide homes, where Bundler installs a project's gems by default.
///
/// A user-wide Python environment, and the Cargo and Go caches, are left
/// out: they say nothing about whether this project's packages are
/// installed, and a project with none there would always be reported.
pub(crate) async fn own_install_roots(
    options: &CrawlerOptions,
    only: Option<&[String]>,
) -> Vec<(Ecosystem, PathBuf)> {
    use socket_patch_core::crawlers::python_crawler::find_local_venv_site_packages;
    let project = std::fs::canonicalize(&options.cwd).unwrap_or_else(|_| options.cwd.clone());
    let inside = |root: &PathBuf| {
        std::fs::canonicalize(root)
            .unwrap_or_else(|_| root.clone())
            .starts_with(&project)
    };
    let mut roots = Vec::new();
    if crawl_selects(only, Ecosystem::Npm) {
        let found = NpmCrawler::for_options(options)
            .get_node_modules_paths(options)
            .await
            .unwrap_or_default();
        roots.extend(
            found
                .into_iter()
                .filter(&inside)
                .map(|root| (Ecosystem::Npm, root)),
        );
    }
    if crawl_selects(only, Ecosystem::Pypi) {
        let found = find_local_venv_site_packages(&options.cwd).await;
        roots.extend(
            found
                .into_iter()
                .filter(&inside)
                .map(|root| (Ecosystem::Pypi, root)),
        );
    }
    if crawl_selects(only, Ecosystem::Gem) {
        let found = RubyCrawler.get_gem_paths(options).await.unwrap_or_default();
        roots.extend(found.into_iter().map(|root| (Ecosystem::Gem, root)));
    }
    if crawl_selects(only, Ecosystem::Composer) {
        let found = ComposerCrawler
            .get_vendor_paths(options)
            .await
            .unwrap_or_default();
        roots.extend(
            found
                .into_iter()
                .filter(&inside)
                .map(|root| (Ecosystem::Composer, root)),
        );
    }
    roots
}

/// The PyPI half of [`crawl_every_ecosystem`]: the project's packages
/// (`declared_only`), or every package installed where it installs.
async fn crawl_pypi(options: &CrawlerOptions, declared_only: bool) -> Vec<CrawledPackage> {
    let crawler = PythonCrawler::new();
    if declared_only {
        crawler.crawl_all(options).await
    } else {
        crawler.crawl_all_installed(options).await
    }
}

/// The crawl behind the entry points above; the fourth element is the npm
/// crawler's `node_modules` roots (empty when npm was not selected).
/// `pypi_declared_only`: see [`crawl_ecosystems_for_name`].
async fn crawl_every_ecosystem(
    options: &CrawlerOptions,
    only: Option<&[String]>,
    pypi_declared_only: bool,
) -> (
    Vec<CrawledPackage>,
    HashMap<Ecosystem, usize>,
    CrawlNotes,
    Vec<PathBuf>,
) {
    // The nine crawlers are independent (none prints, none mutates shared
    // state), so they run concurrently; their blocking walks and
    // subprocesses sit on the blocking pool. Results are consumed in the
    // fixed order below, so packages and counts are exactly the serial
    // run's. Each future is heap-allocated through `boxed` (constructed
    // in that helper's frame) so joining nine does not grow the caller's
    // poll frame by their combined size. Under a tight descriptor limit
    // they run one at a time instead, keeping the serial run's descriptor
    // profile (see `walk_pool`): a crawler treats a failed open as an
    // absent dir, so extra concurrent descriptors could silently drop
    // packages there. A crawler `only` leaves out resolves to its empty
    // result without running.
    macro_rules! crawl {
        ($eco:expr, $crawl:expr) => {
            boxed(move || async move {
                if crawl_selects(only, $eco) {
                    Some($crawl.await)
                } else {
                    None
                }
            })
        };
    }
    let (npm, pypi, cargo, gems, golang, maven, composer, nuget, deno) =
        if walk_pool::fd_limit_is_tight() {
            (
                crawl!(
                    Ecosystem::Npm,
                    NpmCrawler::for_options(options).crawl_all_with_roots(options)
                )
                .await,
                crawl!(Ecosystem::Pypi, crawl_pypi(options, pypi_declared_only)).await,
                crawl!(
                    Ecosystem::Cargo,
                    CargoCrawler.crawl_all_with_discovery(options)
                )
                .await,
                crawl!(
                    Ecosystem::Gem,
                    RubyCrawler.crawl_all_with_discovery(options)
                )
                .await,
                crawl!(Ecosystem::Golang, GoCrawler.crawl_all(options)).await,
                crawl!(Ecosystem::Maven, MavenCrawler.crawl_all(options)).await,
                crawl!(Ecosystem::Composer, ComposerCrawler.crawl_all(options)).await,
                crawl!(Ecosystem::Nuget, NuGetCrawler.crawl_all(options)).await,
                crawl!(Ecosystem::Deno, DenoCrawler.crawl_all(options)).await,
            )
        } else {
            tokio::join!(
                crawl!(
                    Ecosystem::Npm,
                    NpmCrawler::for_options(options).crawl_all_with_roots(options)
                ),
                crawl!(Ecosystem::Pypi, crawl_pypi(options, pypi_declared_only)),
                crawl!(
                    Ecosystem::Cargo,
                    CargoCrawler.crawl_all_with_discovery(options)
                ),
                crawl!(
                    Ecosystem::Gem,
                    RubyCrawler.crawl_all_with_discovery(options)
                ),
                crawl!(Ecosystem::Golang, GoCrawler.crawl_all(options)),
                crawl!(Ecosystem::Maven, MavenCrawler.crawl_all(options)),
                crawl!(Ecosystem::Composer, ComposerCrawler.crawl_all(options)),
                crawl!(Ecosystem::Nuget, NuGetCrawler.crawl_all(options)),
                crawl!(Ecosystem::Deno, DenoCrawler.crawl_all(options)),
            )
        };
    let (npm, npm_roots) = match npm {
        Some((packages, roots)) => (Some(packages), roots),
        None => (None, Vec::new()),
    };
    let (cargo, lockless_cargo) = match cargo {
        Some((packages, lockless)) => (Some(packages), lockless),
        None => (None, None),
    };
    let (gems, gem_discovery) = match gems {
        Some((packages, discovery)) => (Some(packages), discovery),
        None => (None, None),
    };

    let mut all_packages = Vec::new();
    let mut counts: HashMap<Ecosystem, usize> = HashMap::new();
    for (eco, pkgs) in [
        (Ecosystem::Npm, npm),
        (Ecosystem::Pypi, pypi),
        (Ecosystem::Cargo, cargo),
        (Ecosystem::Gem, gems),
        (Ecosystem::Golang, golang),
        (Ecosystem::Maven, maven),
        (Ecosystem::Composer, composer),
        (Ecosystem::Nuget, nuget),
        (Ecosystem::Deno, deno),
    ] {
        let Some(pkgs) = pkgs else {
            continue;
        };
        counts.insert(eco, pkgs.len());
        all_packages.extend(pkgs);
    }

    let notes = CrawlNotes {
        skipped_bundle_config_path: gem_discovery.and_then(|d| d.skipped_config_path),
        lockless_cargo,
    };
    (all_packages, counts, notes, npm_roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a `CrawledPackage` keyed by `purl` whose `path` encodes the
    /// supplied directory, for exercising the merge helpers in isolation.
    fn pkg(purl: &str, path: &str) -> CrawledPackage {
        CrawledPackage {
            name: "n".to_string(),
            version: "v".to_string(),
            namespace: None,
            purl: purl.to_string(),
            path: PathBuf::from(path),
        }
    }

    fn packages(entries: &[(&str, &str)]) -> HashMap<String, CrawledPackage> {
        entries
            .iter()
            .map(|(purl, path)| (purl.to_string(), pkg(purl, path)))
            .collect()
    }

    // ---- merge_first_wins -------------------------------------------------

    #[test]
    fn merge_first_wins_inserts_crawler_keyed_purls() {
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        merge_first_wins(
            &mut out,
            &[],
            packages(&[("pkg:npm/foo@1.0", "/a"), ("pkg:npm/bar@2.0", "/b")]),
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out.get("pkg:npm/foo@1.0"), Some(&vec![PathBuf::from("/a")]));
        assert_eq!(out.get("pkg:npm/bar@2.0"), Some(&vec![PathBuf::from("/b")]));
    }

    #[test]
    fn merge_first_wins_keeps_first_path_across_source_roots() {
        // The macro calls on_match once per discovered source path. A
        // single-copy ecosystem that resolves the same PURL from two source
        // roots (e.g. NuGet's global cache + a project-local packages folder)
        // keeps ONLY the first — matching the historical first-wins contract.
        // Fanning out to every root re-patches what is effectively one install
        // (the docker_e2e_nuget `already_patched` regression); genuine
        // multi-copy fan-out is opt-in per ecosystem (npm, cargo).
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        merge_first_wins(&mut out, &[], packages(&[("pkg:cargo/foo@1.0", "/first")]));
        merge_first_wins(&mut out, &[], packages(&[("pkg:cargo/foo@1.0", "/second")]));
        assert_eq!(
            out.get("pkg:cargo/foo@1.0"),
            Some(&vec![PathBuf::from("/first")])
        );
    }

    #[test]
    fn merge_first_wins_dedups_identical_path() {
        // The same physical path re-observed across calls is recorded once.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        merge_first_wins(&mut out, &[], packages(&[("pkg:cargo/foo@1.0", "/same")]));
        merge_first_wins(&mut out, &[], packages(&[("pkg:cargo/foo@1.0", "/same")]));
        assert_eq!(
            out.get("pkg:cargo/foo@1.0"),
            Some(&vec![PathBuf::from("/same")])
        );
    }

    #[test]
    fn merge_first_wins_keeps_only_first_of_two_distinct_paths() {
        // A single-copy ecosystem (e.g. NuGet) reaches the same logical
        // install from two source roots — global cache + project-local. Only
        // the first is kept, so apply does not double-patch (the regression
        // that broke docker_e2e_nuget with a spurious `already_patched` skip).
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        merge_first_wins(
            &mut out,
            &[],
            packages(&[("pkg:nuget/foo@1.0", "/global/foo")]),
        );
        merge_first_wins(
            &mut out,
            &[],
            packages(&[("pkg:nuget/foo@1.0", "/local/foo")]),
        );
        assert_eq!(
            out.get("pkg:nuget/foo@1.0"),
            Some(&vec![PathBuf::from("/global/foo")])
        );
    }

    #[test]
    fn merge_first_wins_ignores_purls_arg() {
        // The `purls` slice must not influence first-wins merging — only
        // the crawler-returned keys matter.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let unrelated = vec!["pkg:npm/unrelated@9.9".to_string()];
        merge_first_wins(&mut out, &unrelated, packages(&[("pkg:npm/foo@1.0", "/a")]));
        assert_eq!(out.len(), 1);
        assert!(out.contains_key("pkg:npm/foo@1.0"));
    }

    // ---- merge_npm_copies -------------------------------------------------

    /// #633: a pnpm workspace member's link into the root store is the
    /// copy the root walk already found, so it collapses to the first
    /// spelling; a genuine second copy, a missing path and a non-npm PURL
    /// are kept as they are.
    #[cfg(unix)]
    #[tokio::test]
    async fn distinct_npm_copies_drops_a_second_spelling_of_one_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("node_modules/.pnpm/a@1.0.0/node_modules/a");
        let nested = tmp.path().join("node_modules/b/node_modules/a");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&nested).unwrap();
        let member_nm = tmp.path().join("packages/m/node_modules");
        std::fs::create_dir_all(&member_nm).unwrap();
        let link = member_nm.join("a");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        let missing = tmp.path().join("gone");
        let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
        map.insert(
            "pkg:npm/a@1.0.0".into(),
            vec![store.clone(), link.clone(), nested.clone(), missing.clone()],
        );
        map.insert("pkg:gem/a@1.0.0".into(), vec![store.clone(), link.clone()]);
        distinct_npm_copies(&mut map).await;
        assert_eq!(map["pkg:npm/a@1.0.0"], vec![store.clone(), nested, missing]);
        assert_eq!(map["pkg:gem/a@1.0.0"], vec![store, link]);
    }

    #[test]
    fn merge_npm_copies_carries_every_copy_per_purl() {
        // The npm crawler returns EVERY physical copy of a PURL; the merge
        // must carry them all (root-first ordering preserved) so apply
        // patches each — the multi-copy silent-partial fix.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let mut packages: HashMap<String, Vec<CrawledPackage>> = HashMap::new();
        packages.insert(
            "pkg:npm/dup@1.0.0".to_string(),
            vec![
                pkg("pkg:npm/dup@1.0.0", "/nm/dup"),
                pkg("pkg:npm/dup@1.0.0", "/nm/parent/node_modules/dup"),
            ],
        );
        merge_npm_copies(&mut out, &[], packages);
        assert_eq!(
            out.get("pkg:npm/dup@1.0.0"),
            Some(&vec![
                PathBuf::from("/nm/dup"),
                PathBuf::from("/nm/parent/node_modules/dup"),
            ]),
            "both physical copies must be carried, root-first"
        );
    }

    // ---- crates_io_crate_copies --------------------------------------------

    #[test]
    fn crates_io_crate_copies_prefers_crates_io_over_another_registry() {
        // A copy in another registry's dir is dropped wherever the crates.io
        // index dirs list in, but still the copy when it is the only one.
        let corp = PathBuf::from("/src/corp.example-0123456789abcdef/foo-1.0.0");
        let new = PathBuf::from("/src/index.crates.io-1949cf8c6b5b557f/foo-1.0.0");
        let git = PathBuf::from("/src/github.com-1ecc6299db9ec823/foo-1.0.0");
        let other = PathBuf::from("/src/other.example-fedcba9876543210/foo-1.0.0");
        let no_mirror = |_: &Path| false;
        assert_eq!(
            crates_io_crate_copies(vec![corp.clone(), new.clone(), git.clone()], no_mirror),
            vec![new.clone(), git.clone()]
        );
        assert_eq!(
            crates_io_crate_copies(vec![corp.clone()], no_mirror),
            vec![corp.clone()]
        );
        // Only the first-found one of two: nothing says which is the crate.
        assert_eq!(
            crates_io_crate_copies(vec![corp.clone(), other.clone()], no_mirror),
            vec![corp.clone()]
        );

        // #2909: the copy a project behind a mirror builds is the crate
        // too, with a crates.io copy beside it or without one, and wherever
        // another registry's crate lists in.
        let mirror = |path: &Path| path == corp;
        assert_eq!(
            crates_io_crate_copies(vec![corp.clone(), new.clone(), other.clone()], mirror),
            vec![new.clone(), corp.clone()]
        );
        assert_eq!(
            crates_io_crate_copies(vec![other.clone(), corp.clone()], mirror),
            vec![corp.clone()]
        );
    }

    #[test]
    fn crates_io_crate_copies_keeps_every_registry_index_copy() {
        // #339: each index dir's copy is built by a different cargo, so
        // all are carried, in discovery order.
        let copies = vec![
            PathBuf::from("/src/index.crates.io-1949cf8c6b5b557f/cfg-if-1.0.0"),
            PathBuf::from("/src/index.crates.io-6f17d22bba15001f/cfg-if-1.0.0"),
            PathBuf::from("/src/github.com-25cdd57fae9f0462/cfg-if-1.0.0"),
        ];
        assert_eq!(crates_io_crate_copies(copies.clone(), |_| false), copies);
    }

    // ---- merge_variant_copies ----------------------------------------------

    #[test]
    fn merge_variant_copies_accumulates_distinct_store_copies() {
        // The gem crawler resolves the same base PURL from two coexisting
        // stores (scoped + flat) across the macro's per-source-path calls;
        // both copies must be carried, discovery (precedence) order kept,
        // and an identical re-observed path deduped.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        merge_variant_copies(
            &mut out,
            &[],
            packages(&[("pkg:gem/rack@3.1.0", "/scoped/rack-3.1.0")]),
        );
        merge_variant_copies(
            &mut out,
            &[],
            packages(&[("pkg:gem/rack@3.1.0", "/flat/rack-3.1.0")]),
        );
        merge_variant_copies(
            &mut out,
            &[],
            packages(&[("pkg:gem/rack@3.1.0", "/flat/rack-3.1.0")]),
        );
        assert_eq!(
            out.get("pkg:gem/rack@3.1.0"),
            Some(&vec![
                PathBuf::from("/scoped/rack-3.1.0"),
                PathBuf::from("/flat/rack-3.1.0"),
            ]),
            "every distinct copy carried, precedence order kept, dup deduped"
        );
    }

    // ---- merge_qualified --------------------------------------------------

    #[test]
    fn merge_qualified_fans_base_out_to_every_variant() {
        // Crawler is queried with the base PURL and returns it keyed to a
        // single install dir; every caller-supplied qualified variant that
        // strips to that base must map to the same path.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let qualified = vec![
            "pkg:pypi/requests@2.28.0?artifact_id=wheel".to_string(),
            "pkg:pypi/requests@2.28.0?artifact_id=sdist".to_string(),
        ];
        merge_qualified(
            &mut out,
            &qualified,
            packages(&[("pkg:pypi/requests@2.28.0", "/site-packages")]),
        );
        assert_eq!(out.len(), 2);
        assert_eq!(
            out.get("pkg:pypi/requests@2.28.0?artifact_id=wheel"),
            Some(&vec![PathBuf::from("/site-packages")])
        );
        assert_eq!(
            out.get("pkg:pypi/requests@2.28.0?artifact_id=sdist"),
            Some(&vec![PathBuf::from("/site-packages")])
        );
    }

    #[test]
    fn merge_qualified_matches_bare_base_identifier() {
        // A caller may supply the bare base PURL (no `?`); it strips to
        // itself and must still map to the crawler result.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let purls = vec!["pkg:pypi/requests@2.28.0".to_string()];
        merge_qualified(
            &mut out,
            &purls,
            packages(&[("pkg:pypi/requests@2.28.0", "/sp")]),
        );
        assert_eq!(
            out.get("pkg:pypi/requests@2.28.0"),
            Some(&vec![PathBuf::from("/sp")])
        );
    }

    #[test]
    fn merge_qualified_does_not_cross_versions() {
        // A variant of a *different* version must not be mapped to the
        // crawler result for 2.28.0.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let purls = vec!["pkg:pypi/requests@2.29.0?artifact_id=wheel".to_string()];
        merge_qualified(
            &mut out,
            &purls,
            packages(&[("pkg:pypi/requests@2.28.0", "/sp")]),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn merge_qualified_drops_base_with_no_caller_variant() {
        // Rollback semantics: the result map must contain only
        // caller-supplied (manifest) PURLs. A crawler-returned base PURL
        // with no qualified caller variant that strips to it must be
        // dropped, never inserted under its bare base key. Guards against
        // a regression that leaks the raw crawler key into the output.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let purls = vec!["pkg:pypi/flask@3.0.0?artifact_id=wheel".to_string()];
        merge_qualified(
            &mut out,
            &purls,
            packages(&[("pkg:pypi/requests@2.28.0", "/sp")]),
        );
        assert!(out.is_empty());
        assert!(!out.contains_key("pkg:pypi/requests@2.28.0"));
    }

    #[test]
    fn merge_qualified_isolates_distinct_bases_in_one_call() {
        // Two unrelated installed packages returned together must each map
        // only to their own qualified variant — no cross-base bleed.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let purls = vec![
            "pkg:pypi/requests@2.28.0?artifact_id=wheel".to_string(),
            "pkg:pypi/flask@3.0.0?artifact_id=sdist".to_string(),
        ];
        merge_qualified(
            &mut out,
            &purls,
            packages(&[
                ("pkg:pypi/requests@2.28.0", "/req"),
                ("pkg:pypi/flask@3.0.0", "/flask"),
            ]),
        );
        assert_eq!(out.len(), 2);
        assert_eq!(
            out.get("pkg:pypi/requests@2.28.0?artifact_id=wheel"),
            Some(&vec![PathBuf::from("/req")])
        );
        assert_eq!(
            out.get("pkg:pypi/flask@3.0.0?artifact_id=sdist"),
            Some(&vec![PathBuf::from("/flask")])
        );
    }

    #[test]
    fn merge_gem_copies_keeps_each_variants_paths_in_discovery_order() {
        let a = "pkg:gem/a@1";
        let b = "pkg:gem/b@2";
        let purls = vec![
            format!("{a}?platform=ruby"),
            format!("{b}?platform=ruby"),
            format!("{a}?platform=arm64-darwin"),
        ];
        let copies = HashMap::from([
            (
                a.to_owned(),
                vec![pkg(a, "/a1"), pkg(a, "/a2"), pkg(a, "/a1")],
            ),
            (b.to_owned(), vec![pkg(b, "/b")]),
        ]);
        let mut out = HashMap::new();
        merge_each_copy(merge_qualified, &mut out, &purls, copies);
        assert_eq!(out.len(), 3);
        assert_eq!(out[&purls[0]], [PathBuf::from("/a1"), PathBuf::from("/a2")]);
        assert_eq!(out[&purls[1]], [PathBuf::from("/b")]);
        assert_eq!(out[&purls[2]], out[&purls[0]]);
    }

    #[test]
    fn merge_qualified_keeps_first_path_per_qualified_key() {
        // First discovered path leads for a given qualified key, mirroring
        // the per-path iteration in the scan macro. A distinct second path
        // accumulates after it (release-variant ecosystems install one dir,
        // so in practice the second is the same path and dedups away).
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let purls = vec!["pkg:gem/nokogiri@1.16.5?platform=arm64-darwin".to_string()];
        merge_qualified(
            &mut out,
            &purls,
            packages(&[("pkg:gem/nokogiri@1.16.5", "/first")]),
        );
        merge_qualified(
            &mut out,
            &purls,
            packages(&[("pkg:gem/nokogiri@1.16.5", "/second")]),
        );
        let paths = out
            .get("pkg:gem/nokogiri@1.16.5?platform=arm64-darwin")
            .expect("qualified key present");
        assert_eq!(paths.first(), Some(&PathBuf::from("/first")));
    }

    // ---- purls_override helpers ------------------------------------------

    #[test]
    fn dedup_qualified_purls_strips_and_dedupes() {
        let purls = vec![
            "pkg:pypi/requests@2.28.0?artifact_id=wheel".to_string(),
            "pkg:pypi/requests@2.28.0?artifact_id=sdist".to_string(),
            "pkg:pypi/requests@2.28.0".to_string(),
        ];
        let mut out = dedup_qualified_purls(&purls);
        out.sort();
        assert_eq!(out, vec!["pkg:pypi/requests@2.28.0".to_string()]);
    }

    #[test]
    fn dedup_qualified_purls_keeps_distinct_bases() {
        let purls = vec![
            "pkg:pypi/requests@2.28.0?artifact_id=wheel".to_string(),
            "pkg:pypi/flask@3.0.0?artifact_id=wheel".to_string(),
        ];
        let mut out = dedup_qualified_purls(&purls);
        out.sort();
        assert_eq!(
            out,
            vec![
                "pkg:pypi/flask@3.0.0".to_string(),
                "pkg:pypi/requests@2.28.0".to_string(),
            ]
        );
    }

    #[test]
    fn merge_first_wins_accumulates_distinct_keys_across_calls() {
        // The shared `out` map is fed once per discovered path and once per
        // ecosystem; distinct keys from separate calls must all survive.
        let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
        merge_first_wins(&mut out, &[], packages(&[("pkg:npm/foo@1.0", "/a")]));
        merge_first_wins(&mut out, &[], packages(&[("pkg:cargo/bar@2.0", "/b")]));
        merge_first_wins(&mut out, &[], packages(&[("pkg:gem/baz@3.0", "/c")]));
        assert_eq!(out.len(), 3);
        assert_eq!(out.get("pkg:npm/foo@1.0"), Some(&vec![PathBuf::from("/a")]));
        assert_eq!(
            out.get("pkg:cargo/bar@2.0"),
            Some(&vec![PathBuf::from("/b")])
        );
        assert_eq!(out.get("pkg:gem/baz@3.0"), Some(&vec![PathBuf::from("/c")]));
    }

    #[test]
    fn passthrough_purls_is_identity() {
        let purls = vec!["pkg:npm/foo@1.0".to_string(), "pkg:npm/bar@2.0".to_string()];
        assert_eq!(passthrough_purls(&purls), purls);
    }

    /// The dedup/merge release-variant treatment must stay aligned with
    /// `Ecosystem::supports_release_variants()`. If a new ecosystem flips
    /// that predicate, this test flags that `dispatch_find` needs the
    /// matching `dedup_qualified_purls` + `variant_merge` wiring.
    #[test]
    fn release_variant_predicate_matches_dispatch_expectations() {
        assert!(Ecosystem::Pypi.supports_release_variants());
        assert!(Ecosystem::Gem.supports_release_variants());
        assert!(Ecosystem::Maven.supports_release_variants());
        assert!(!Ecosystem::Npm.supports_release_variants());
        assert!(!Ecosystem::Cargo.supports_release_variants());
        assert!(!Ecosystem::Golang.supports_release_variants());
        assert!(!Ecosystem::Composer.supports_release_variants());
        assert!(!Ecosystem::Nuget.supports_release_variants());
        assert!(!Ecosystem::Deno.supports_release_variants());
    }

    #[test]
    fn partition_purls_no_filter_single_npm() {
        let purls = vec!["pkg:npm/foo@1.0".to_string()];
        let map = partition_purls(&purls, None);
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get(&Ecosystem::Npm),
            Some(&vec!["pkg:npm/foo@1.0".to_string()])
        );
    }

    #[test]
    fn partition_purls_no_filter_mixed_ecosystems() {
        let purls = vec![
            "pkg:npm/foo@1.0".to_string(),
            "pkg:pypi/bar@2.0".to_string(),
            "pkg:cargo/baz@3.0".to_string(),
        ];
        let map = partition_purls(&purls, None);
        assert_eq!(map.len(), 3);
        assert_eq!(
            map.get(&Ecosystem::Npm),
            Some(&vec!["pkg:npm/foo@1.0".to_string()])
        );
        assert_eq!(
            map.get(&Ecosystem::Pypi),
            Some(&vec!["pkg:pypi/bar@2.0".to_string()])
        );
        assert_eq!(
            map.get(&Ecosystem::Cargo),
            Some(&vec!["pkg:cargo/baz@3.0".to_string()])
        );
    }

    #[test]
    fn partition_purls_no_filter_empty_input() {
        let purls: Vec<String> = Vec::new();
        let map = partition_purls(&purls, None);
        assert!(map.is_empty());
    }

    #[test]
    fn partition_purls_no_filter_duplicate_purls_preserved() {
        let purls = vec!["pkg:npm/foo@1.0".to_string(), "pkg:npm/foo@1.0".to_string()];
        let map = partition_purls(&purls, None);
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get(&Ecosystem::Npm),
            Some(&vec![
                "pkg:npm/foo@1.0".to_string(),
                "pkg:npm/foo@1.0".to_string(),
            ])
        );
    }

    #[test]
    fn partition_purls_no_filter_unknown_ecosystem_dropped() {
        let purls = vec!["pkg:weirdo/x@1".to_string()];
        let map = partition_purls(&purls, None);
        assert!(map.is_empty());
    }

    /// What `partition_purls` drops is classified, never lost: an unknown
    /// or mis-cased purl type is an unsupported ecosystem, anything that is
    /// not `pkg:<type>/<name>` is not a purl. `--ecosystems` scopes the run
    /// to known ecosystems, so nothing is reported under it.
    #[test]
    fn unsupported_keys_classifies_what_the_partition_drops() {
        let purls: Vec<String> = [
            "pkg:npm/ok@1.0.0",
            "pkg:swift/github.com/apple/swift-nio@2.60.0",
            "pkg:NPM/left-pad@1.3.0",
            "left-pad@1.3.0",
            "pkg:npm",
            "pkg:/x@1",
            "pkg:sw ift/x@1",
            "pkg:swift/",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let common = GlobalArgs::default();
        let keys = unsupported_keys(&common, &purls);
        let of = |kind: UnsupportedKey| -> Vec<&str> {
            keys.iter()
                .filter(|(_, k)| *k == kind)
                .map(|(key, _)| key.as_str())
                .collect()
        };
        assert_eq!(
            of(UnsupportedKey::Ecosystem),
            vec![
                "pkg:NPM/left-pad@1.3.0",
                "pkg:swift/github.com/apple/swift-nio@2.60.0"
            ]
        );
        assert_eq!(
            of(UnsupportedKey::NotAPurl),
            vec![
                "left-pad@1.3.0",
                "pkg:/x@1",
                "pkg:npm",
                "pkg:sw ift/x@1",
                "pkg:swift/"
            ]
        );

        let scoped = GlobalArgs {
            ecosystems: Some(vec!["npm".to_string()]),
            ..GlobalArgs::default()
        };
        assert!(unsupported_keys(&scoped, &purls).is_empty());

        let (events, warning) =
            unsupported_ecosystem_report(&keys, "applied").expect("two unsupported records");
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .all(|e| e.error_code.as_deref() == Some("unsupported_ecosystem")));
        assert_eq!(warning.code, "unsupported_ecosystem");
        assert_eq!(
            warning.detail,
            "2 manifest patches were not applied: their purls have types this version of \
             socket-patch does not support (a newer version may have recorded them): \
             pkg:NPM/left-pad@1.3.0 (purl types are lowercase: use `pkg:npm/`), \
             pkg:swift/github.com/apple/swift-nio@2.60.0"
        );
        assert!(unsupported_ecosystem_report(&keys[..0], "applied").is_none());
        assert!(UnsupportedKey::Ecosystem
            .detail("pkg:swift/x@1")
            .contains("`pkg:swift` packages"));
    }

    #[test]
    fn partition_purls_allow_list_excludes_one() {
        let purls = vec![
            "pkg:npm/foo@1.0".to_string(),
            "pkg:pypi/bar@2.0".to_string(),
        ];
        let allowed = vec!["npm".to_string()];
        let map = partition_purls(&purls, Some(allowed.as_slice()));
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get(&Ecosystem::Npm),
            Some(&vec!["pkg:npm/foo@1.0".to_string()])
        );
        assert!(!map.contains_key(&Ecosystem::Pypi));
    }

    #[test]
    fn partition_purls_allow_list_matches_none() {
        let purls = vec!["pkg:npm/foo@1.0".to_string()];
        let allowed = vec!["pypi".to_string()];
        let map = partition_purls(&purls, Some(allowed.as_slice()));
        assert!(map.is_empty());
    }

    #[test]
    fn partition_purls_allow_list_matches_all() {
        let purls = vec![
            "pkg:npm/foo@1.0".to_string(),
            "pkg:pypi/bar@2.0".to_string(),
        ];
        let allowed = vec!["npm".to_string(), "pypi".to_string()];
        let map = partition_purls(&purls, Some(allowed.as_slice()));
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get(&Ecosystem::Npm),
            Some(&vec!["pkg:npm/foo@1.0".to_string()])
        );
        assert_eq!(
            map.get(&Ecosystem::Pypi),
            Some(&vec!["pkg:pypi/bar@2.0".to_string()])
        );
    }

    #[test]
    fn partition_purls_allow_list_is_exact_match() {
        // The `--ecosystems` filter must compare against `cli_name()`
        // exactly: neither a prefix (`"np"`) nor a different case (`"NPM"`)
        // may smuggle an out-of-scope PURL through. Guards the dispatch
        // filter against becoming a loose/catch-all match.
        let purls = vec!["pkg:npm/foo@1.0".to_string()];
        for bad in ["np", "npmm", "NPM", "Npm", " npm", "npm "] {
            let allowed = vec![bad.to_string()];
            let map = partition_purls(&purls, Some(allowed.as_slice()));
            assert!(
                map.is_empty(),
                "allow-list entry {bad:?} must not match cli_name \"npm\""
            );
        }
        // The exact name still matches.
        let allowed = vec!["npm".to_string()];
        let map = partition_purls(&purls, Some(allowed.as_slice()));
        assert!(map.contains_key(&Ecosystem::Npm));
    }

    #[test]
    fn partition_purls_empty_allow_list_matches_nothing() {
        let purls = vec![
            "pkg:npm/foo@1.0".to_string(),
            "pkg:pypi/bar@2.0".to_string(),
        ];
        let allowed: Vec<String> = Vec::new();
        let map = partition_purls(&purls, Some(allowed.as_slice()));
        assert!(map.is_empty());
    }

    // ---- dispatch_find orchestration (end-to-end via real crawlers) ------
    //
    // The pure merge/override helpers above are covered in isolation. These
    // exercise the full `dispatch_find` wiring — discover-paths → find_by_purls
    // → unified `purl -> path` map — through the real npm crawler against a
    // temp `node_modules`, so a regression in the macro plumbing (wrong
    // crawler/path method, dropped result, swapped merge) is caught.

    /// Lay down `node_modules/<name>/package.json` under `root` with the
    /// given version, returning the package directory the crawler should
    /// resolve the PURL to.
    fn write_npm_package(root: &std::path::Path, name: &str, version: &str) -> PathBuf {
        let pkg_dir = root.join("node_modules").join(name);
        write_package_json(&pkg_dir, name, version);
        pkg_dir
    }

    fn local_options(cwd: PathBuf) -> CrawlerOptions {
        CrawlerOptions {
            cwd,
            global: false,
            global_prefix: None,
        }
    }

    /// The base-keyed PURL lookup (`find_all_packages_for_purls` collapsed
    /// to one copy per PURL). No production caller — every resolver keys by
    /// the caller's qualified spelling — kept here so the tests below can
    /// pin the contrast with [`find_packages_for_rollback`].
    async fn find_packages_for_purls(
        partitioned: &HashMap<Ecosystem, Vec<String>>,
        options: &CrawlerOptions,
        silent: bool,
    ) -> HashMap<String, PathBuf> {
        collapse_to_first(find_all_packages_for_purls(partitioned, options, silent).await)
    }

    #[tokio::test]
    async fn find_packages_for_purls_maps_npm_purl_to_install_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = write_npm_package(tmp.path(), "foo", "1.0.0");

        let partitioned = partition_purls(&["pkg:npm/foo@1.0.0".to_string()], None);
        let out =
            find_packages_for_purls(&partitioned, &local_options(tmp.path().to_path_buf()), true)
                .await;

        // The unified map must key the result by the exact PURL handed in
        // (npm = passthrough + first-wins) and point at the install dir.
        assert_eq!(out.get("pkg:npm/foo@1.0.0"), Some(&pkg_dir));
    }

    /// The dispatch wiring over a vlt store: a direct dep resolves at its
    /// importer link, a transitive-only dep at its `.vlt/<DepID>` store
    /// copy (here a legacy-era modifier-extra id), and both come back keyed
    /// by the exact PURLs handed in.
    #[tokio::test]
    async fn find_packages_for_purls_maps_npm_purl_to_vlt_store_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        let store = nm.join(".vlt");
        let direct = write_npm_package(&store.join("~npm~foo@1.0.0"), "foo", "1.0.0");
        let transitive = write_npm_package(
            &store.join("··ms@2.1.3·%3Aroot%20%3E%20%23debug%20%3E%20%23ms"),
            "ms",
            "2.1.3",
        );
        #[cfg(unix)]
        std::os::unix::fs::symlink(&direct, nm.join("foo")).unwrap();

        let purls = [
            "pkg:npm/foo@1.0.0".to_string(),
            "pkg:npm/ms@2.1.3".to_string(),
        ];
        let partitioned = partition_purls(&purls, None);
        let out =
            find_packages_for_purls(&partitioned, &local_options(tmp.path().to_path_buf()), true)
                .await;
        #[cfg(unix)]
        assert_eq!(out.get("pkg:npm/foo@1.0.0"), Some(&nm.join("foo")));
        #[cfg(not(unix))]
        assert_eq!(out.get("pkg:npm/foo@1.0.0"), Some(&direct));
        assert_eq!(out.get("pkg:npm/ms@2.1.3"), Some(&transitive));
    }

    /// Multi-copy at the dispatch layer: `find_all_packages_for_purls`
    /// must carry EVERY physical copy of a duplicated npm PURL (a root copy
    /// plus a nested duplicate), root-copy-first. `apply` iterates this to
    /// patch both copies.
    #[tokio::test]
    async fn find_all_packages_for_purls_carries_every_duplicate_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let root_copy = write_npm_package(tmp.path(), "dup", "1.0.0");
        // A genuine second physical copy nested under `parent`.
        let parent_nm = tmp.path().join("node_modules").join("parent");
        write_npm_package(&parent_nm, "dup", "1.0.0");
        let nested_copy = parent_nm.join("node_modules").join("dup");
        // `parent`'s own package.json so the nested node_modules has an owner.
        std::fs::write(
            parent_nm.join("package.json"),
            r#"{"name":"parent","version":"1.0.0"}"#,
        )
        .unwrap();

        let partitioned = partition_purls(&["pkg:npm/dup@1.0.0".to_string()], None);
        let out = find_all_packages_for_purls(
            &partitioned,
            &local_options(tmp.path().to_path_buf()),
            true,
        )
        .await;

        let copies = out.get("pkg:npm/dup@1.0.0").expect("dup resolves");
        assert_eq!(
            copies.len(),
            2,
            "both copies must be carried; got {copies:?}"
        );
        assert_eq!(copies[0], root_copy, "root copy first");
        assert!(copies.contains(&nested_copy), "nested copy must be present");

        // The collapsing wrapper (test-only; pins the one-representative
        // contract) keeps exactly the root-preferred copy.
        let single =
            find_packages_for_purls(&partitioned, &local_options(tmp.path().to_path_buf()), true)
                .await;
        assert_eq!(single.get("pkg:npm/dup@1.0.0"), Some(&root_copy));
    }

    /// #1494: run from a workspace member, a member's alias link into the
    /// root store (`packages/a/node_modules/lp`, vlt's layout here) is the
    /// only route to the copy, so the copy lookups must return it; a link
    /// to another version must not count. From the root the store copy is
    /// found and the link is not added: the apply engine's store fan-out
    /// already reaches a link's peer variant, and a second visit would be
    /// #633's phantom `already_patched`. Path scoping still sees it.
    #[cfg(unix)]
    #[tokio::test]
    async fn multi_copy_lookups_take_a_member_alias_link_into_the_root_store() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let store = root.join("node_modules/.vlt");
        let store_copy = write_npm_package(&store.join("~npm~left-pad@1.3.0"), "left-pad", "1.3.0");
        write_npm_package(&store.join("~npm~left-pad@1.2.0"), "left-pad", "1.2.0");
        let member_nm = root.join("packages/a/node_modules");
        std::fs::create_dir_all(&member_nm).unwrap();
        std::os::unix::fs::symlink(
            "../../../node_modules/.vlt/~npm~left-pad@1.3.0/node_modules/left-pad",
            member_nm.join("lp"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../../../node_modules/.vlt/~npm~left-pad@1.2.0/node_modules/left-pad",
            member_nm.join("old"),
        )
        .unwrap();
        let purl = "pkg:npm/left-pad@1.3.0".to_string();
        let partitioned = partition_purls(std::slice::from_ref(&purl), None);

        let member = local_options(root.join("packages/a"));
        let link = vec![member_nm.join("lp")];
        let applied = find_all_packages_for_purls(&partitioned, &member, true).await;
        assert_eq!(applied.get(&purl), Some(&link), "{applied:?}");
        let rolled = find_all_packages_for_rollback(&partitioned, &member, true).await;
        assert_eq!(rolled.get(&purl), Some(&link), "{rolled:?}");
        let one = find_packages_for_rollback(&partitioned, &member, true).await;
        assert_eq!(one.get(&purl), Some(&link[0]), "{one:?}");

        let at_root = local_options(root.to_path_buf());
        let store_only = vec![store_copy.clone()];
        let applied = find_all_packages_for_purls(&partitioned, &at_root, true).await;
        assert_eq!(applied.get(&purl), Some(&store_only), "{applied:?}");
        let rolled = find_all_packages_for_rollback(&partitioned, &at_root, true).await;
        assert_eq!(rolled.get(&purl), Some(&store_only), "{rolled:?}");
        let scoped = find_package_paths_for_path_scope(&partitioned, &at_root, true, None).await;
        assert_eq!(
            scoped.get(&purl),
            Some(&vec![store_copy, member_nm.join("lp")]),
            "{scoped:?}"
        );
    }

    /// Multi-copy for gem (mirrors the npm test above): bundler's scoped
    /// (`<engine>/<abi>/gems`) and flat (`gems/`) store layouts coexist under
    /// one `vendor/bundle` root — a bundler-2 `--path` install beside a
    /// bundler-1 env install — each holding a REAL physical copy of the same
    /// `gem@version`. `find_all_packages_for_purls` (apply's resolver) must
    /// carry BOTH copies, highest-precedence store first. First-wins merging
    /// resolved ONE copy, apply patched it and reported success while the
    /// other bundler loaded the pristine (vulnerable) sibling.
    #[tokio::test]
    async fn find_all_packages_for_purls_carries_every_gem_store_copy() {
        let tmp = tempfile::tempdir().unwrap();
        // No Gemfile on purpose: env/config bundle roots are manifest-gated,
        // so an ambient BUNDLE_PATH on the dev machine cannot perturb this
        // test; the implicit vendor/bundle probe is ungated.
        let bundle = tmp.path().join("vendor").join("bundle");
        let scoped_copy = bundle
            .join("ruby")
            .join("3.2.0")
            .join("gems")
            .join("rack-3.1.0");
        let flat_copy = bundle.join("gems").join("rack-3.1.0");
        std::fs::create_dir_all(scoped_copy.join("lib")).unwrap();
        std::fs::create_dir_all(flat_copy.join("lib")).unwrap();
        // The specifications/ sibling marks the flat layout as a real gem home.
        std::fs::create_dir_all(bundle.join("specifications")).unwrap();

        let purl = "pkg:gem/rack@3.1.0".to_string();
        let partitioned = partition_purls(std::slice::from_ref(&purl), None);
        let opts = local_options(tmp.path().to_path_buf());

        let out = find_all_packages_for_purls(&partitioned, &opts, true).await;
        let copies = out.get(&purl).expect("gem resolves");
        assert_eq!(
            copies.len(),
            2,
            "both coexisting store copies must be carried; got {copies:?}"
        );
        assert_eq!(copies[0], scoped_copy, "scoped store copy first");
        assert!(copies.contains(&flat_copy), "flat store copy present");

        // The collapsing wrapper (test-only; pins the one-representative
        // contract) keeps the first store's copy.
        let single = find_packages_for_purls(&partitioned, &opts, true).await;
        assert_eq!(single.get(&purl), Some(&scoped_copy));
    }

    /// #2892: once the project forces the ruby platform, the prebuild
    /// beside the ruby gem in its own Bundler path is no copy Bundler
    /// loads. The record of the platform gem itself keeps that copy, and
    /// so does a gem home outside the project's path, which plain
    /// RubyGems and other projects load from.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_prebuild_bundler_never_loads_is_dropped_only_in_the_projects_bundle_path() {
        let _env = crate::bundler_env_unset();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(
            root.join("Gemfile"),
            "source 'https://rubygems.org'\ngem 'rack', force_ruby_platform: true\ngem 'puma'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Gemfile.lock"),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.0.0)\n    puma (6.0.0-x86_64-linux)\n    rack (3.1.0)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  puma\n  rack\n",
        )
        .unwrap();
        let store = root.join("vendor/bundle/ruby/3.3.0/gems");
        let shared = tmp.path().join("shared-home/gems");
        let dirs = |home: &Path, name: &str| {
            let copies = vec![home.join(name), home.join(format!("{name}-x86_64-linux"))];
            for copy in &copies {
                std::fs::create_dir_all(copy.join("lib")).unwrap();
            }
            copies
        };
        let rack = dirs(&store, "rack-3.1.0");
        let rack_shared = dirs(&shared, "rack-3.1.0");
        // The lock names puma's prebuild: that copy is the project's.
        let puma = dirs(&store, "puma-6.0.0");
        // A prebuild with no ruby gem beside it.
        let lone = vec![shared.join("rack-3.1.0-arm64-darwin")];

        let ruby_key = "pkg:gem/rack@3.1.0?platform=ruby".to_string();
        let bare_key = "pkg:gem/rack@3.1.0".to_string();
        let platform_key = "pkg:gem/rack@3.1.0?platform=x86_64-linux".to_string();
        let other_platform_key = "pkg:gem/rack@3.1.0?platform=arm64-darwin".to_string();
        let puma_key = "pkg:gem/puma@6.0.0".to_string();
        let all_rack: Vec<PathBuf> = [rack.clone(), rack_shared.clone(), lone.clone()].concat();
        let mut copies = HashMap::from([
            (ruby_key.clone(), all_rack.clone()),
            (bare_key.clone(), all_rack.clone()),
            (platform_key.clone(), all_rack.clone()),
            (other_platform_key.clone(), all_rack.clone()),
            (puma_key.clone(), puma.clone()),
        ]);
        let opts = local_options(root.to_path_buf());
        drop_prebuilds_bundler_never_loads(&mut copies, &opts, &HashSet::new()).await;
        let kept: Vec<PathBuf> =
            [vec![rack[0].clone()], rack_shared.clone(), lone.clone()].concat();
        assert_eq!(copies[&ruby_key], kept);
        assert_eq!(copies[&bare_key], kept);
        assert_eq!(
            copies[&other_platform_key], kept,
            "the record of another platform's gem"
        );
        assert_eq!(
            copies[&platform_key], all_rack,
            "the platform gem's own record"
        );
        assert_eq!(copies[&puma_key], puma, "a build the lock names");

        // A gem `vex` attests as vendored keeps every copy to disclose.
        let mut copies = HashMap::from([(bare_key.clone(), all_rack.clone())]);
        let disclosed = HashSet::from([PurlKey::new(&bare_key)]);
        drop_prebuilds_bundler_never_loads(&mut copies, &opts, &disclosed).await;
        assert_eq!(copies[&bare_key], all_rack);
    }

    /// A gem home `GEM_HOME` or `GEM_PATH` names is the same home under
    /// another spelling: through `..`, and through a symlink.
    #[test]
    fn a_rubygems_home_is_recognized_under_another_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("vendor/bundle/ruby/3.3.0");
        let gems = home.join("gems");
        std::fs::create_dir_all(&gems).unwrap();
        let other = tmp.path().join("other");
        std::fs::create_dir_all(other.join("gems")).unwrap();

        assert!(is_rubygems_home(&gems, std::slice::from_ref(&home)));
        let dotted = tmp.path().join("other/../vendor/bundle/ruby/3.3.0");
        assert!(is_rubygems_home(&gems, &[other.clone(), dotted]));
        assert!(!is_rubygems_home(&gems, std::slice::from_ref(&other)));
        assert!(!is_rubygems_home(&gems, &[]));
        // A home that does not exist is compared as written.
        let missing = tmp.path().join("missing");
        assert!(is_rubygems_home(
            &missing.join("gems"),
            std::slice::from_ref(&missing)
        ));
        #[cfg(unix)]
        {
            let link = tmp.path().join("gem-home");
            std::os::unix::fs::symlink(&home, &link).unwrap();
            assert!(is_rubygems_home(&gems, std::slice::from_ref(&link)));
            assert!(is_rubygems_home(&link.join("gems"), &[home]));
        }
    }

    fn npm_scope(root: &std::path::Path) -> crate::args::GlobalArgs {
        crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            ecosystems: Some(vec!["npm".to_string()]),
            ..crate::args::GlobalArgs::default()
        }
    }

    fn sorted(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
        paths.sort();
        paths
    }

    fn write_package_json(dir: &std::path::Path, name: &str, version: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}"}}"#),
        )
        .unwrap();
    }

    /// The every-copy lookup `vex` judges hosted npm purls by takes alias
    /// installs as copies beside the own-name one: scoped keys, nested trees
    /// and scoped targets count; hidden dirs, other versions and symlinks do
    /// not. No second alias walk backs this lookup up.
    #[tokio::test]
    async fn manifest_copies_take_npm_alias_installs_only() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let nm = root.join("node_modules");
        write_package_json(&nm.join("minimist"), "minimist", "1.2.2");
        write_package_json(&nm.join("mm"), "minimist", "1.2.2");
        write_package_json(&nm.join("@me/mm"), "minimist", "1.2.2");
        write_package_json(&nm.join("dep/node_modules/deep"), "minimist", "1.2.2");
        write_package_json(&nm.join("old"), "minimist", "1.2.8");
        write_package_json(
            &nm.join(".pnpm/minimist@1.2.2/node_modules/x"),
            "minimist",
            "1.2.2",
        );
        write_package_json(&nm.join("sc"), "@scope/pkg", "1.0.0");
        #[cfg(unix)]
        std::os::unix::fs::symlink(nm.join("mm"), nm.join("linked")).unwrap();

        let purls = vec![
            "pkg:npm/minimist@1.2.2".to_string(),
            "pkg:npm/%40scope/pkg@1.0.0".to_string(),
        ];
        let found =
            find_manifest_package_copies_reusing(&purls, &npm_scope(root), true, None).await;
        assert_eq!(
            sorted(found["pkg:npm/minimist@1.2.2"].clone()),
            sorted(vec![
                nm.join("@me/mm"),
                nm.join("dep/node_modules/deep"),
                nm.join("minimist"),
                nm.join("mm"),
            ])
        );
        assert_eq!(found["pkg:npm/%40scope/pkg@1.0.0"], vec![nm.join("sc")]);
    }

    /// A workspace member's alias install is a consumed copy even when the
    /// root holds the package under its own name: every importer tree the
    /// crawler enumerates is searched, and `--global-prefix` searches the
    /// prefix.
    #[tokio::test]
    async fn manifest_copies_walk_every_npm_workspace_members_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_package_json(&root.join("node_modules/left-pad"), "left-pad", "1.3.0");
        write_package_json(
            &root.join("packages/a/node_modules/lp"),
            "left-pad",
            "1.3.0",
        );
        write_package_json(
            &root.join("packages/a/node_modules/dep/node_modules/deep"),
            "left-pad",
            "1.3.0",
        );
        write_package_json(
            &root.join("apps/web/node_modules/@me/lp"),
            "left-pad",
            "1.3.0",
        );
        write_package_json(
            &root.join("apps/web/node_modules/left-pad"),
            "left-pad",
            "1.3.0",
        );

        let purl = "pkg:npm/left-pad@1.3.0";
        let got =
            find_manifest_package_copies_reusing(&[purl.to_string()], &npm_scope(root), true, None)
                .await;
        assert_eq!(
            sorted(got[purl].clone()),
            sorted(vec![
                root.join("apps/web/node_modules/@me/lp"),
                root.join("apps/web/node_modules/left-pad"),
                root.join("node_modules/left-pad"),
                root.join("packages/a/node_modules/dep/node_modules/deep"),
                root.join("packages/a/node_modules/lp"),
            ])
        );

        let prefix = root.join("packages/a/node_modules");
        let under_prefix = crate::args::GlobalArgs {
            global_prefix: Some(prefix.clone()),
            ..npm_scope(root)
        };
        let got =
            find_manifest_package_copies_reusing(&[purl.to_string()], &under_prefix, true, None)
                .await;
        assert_eq!(
            sorted(got[purl].clone()),
            vec![prefix.join("dep/node_modules/deep"), prefix.join("lp")]
        );
    }

    #[tokio::test]
    async fn find_packages_for_purls_skips_version_mismatch() {
        // The crawler only matches an installed dir whose version equals the
        // PURL's; a mismatched version must yield no mapping (guards against
        // the dispatch returning a path for the wrong release).
        let tmp = tempfile::tempdir().unwrap();
        write_npm_package(tmp.path(), "foo", "2.0.0");

        let partitioned = partition_purls(&["pkg:npm/foo@1.0.0".to_string()], None);
        let out =
            find_packages_for_purls(&partitioned, &local_options(tmp.path().to_path_buf()), true)
                .await;
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn find_packages_for_rollback_keeps_full_npm_key() {
        // Non-variant ecosystems keep their own crawler-keyed merge (npm:
        // `merge_npm_copies`) even on the rollback path, so a qualified npm PURL must round-trip under its exact key
        // (a regression that routed npm through `merge_qualified` would drop
        // it, since the crawler echoes the verbatim PURL back).
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = write_npm_package(tmp.path(), "foo", "1.0.0");

        let qualified = "pkg:npm/foo@1.0.0?vcs_url=git@github.com".to_string();
        let partitioned = partition_purls(std::slice::from_ref(&qualified), None);
        let out = find_packages_for_rollback(
            &partitioned,
            &local_options(tmp.path().to_path_buf()),
            true,
        )
        .await;
        assert_eq!(out.get(&qualified), Some(&pkg_dir));
    }

    #[tokio::test]
    async fn find_packages_for_rollback_resolves_installed_qualified_gem() {
        // Regression for the vendor lookup path (vendor.rs): every real
        // production gem/pypi patch PURL is QUALIFIED (`?platform=` /
        // `?artifact_id=`), but the crawler only knows the BASE PURL.
        // `vendor` must resolve installed packages via the qualified-aware
        // rollback resolver so its `all_packages.contains_key(qualified)`
        // check recognizes the installed gem. Using `find_packages_for_purls`
        // (base-keyed) misses the qualified key, falsely classifying the
        // installed gem "not installed" (spurious `vendor_fetched_missing`
        // events and a gem platform coin-flip).
        let tmp = tempfile::tempdir().unwrap();
        // A platform gem installs into a `<name>-<version>` dir (with an
        // optional `-<platform>` suffix); lay down the plain-platform case.
        let gem_dir = tmp.path().join("activestorage-7.0.2.2");
        std::fs::create_dir_all(gem_dir.join("lib")).unwrap();

        // `global_prefix` makes the gem crawler treat `tmp` as the gems root
        // directly (same shortcut the ruby crawler's own tests use).
        let options = CrawlerOptions {
            cwd: tmp.path().to_path_buf(),
            global: false,
            global_prefix: Some(tmp.path().to_path_buf()),
        };

        let qualified = "pkg:gem/activestorage@7.0.2.2?platform=ruby".to_string();
        let partitioned = partition_purls(std::slice::from_ref(&qualified), None);

        // The vendor lookup path: the qualified manifest PURL is resolved to
        // the installed dir under its EXACT qualified key.
        let rollback = find_packages_for_rollback(&partitioned, &options, true).await;
        assert_eq!(
            rollback.get(&qualified),
            Some(&gem_dir),
            "installed qualified gem must resolve under its qualified key"
        );

        // A base-keyed collapse keys by the BASE PURL only, so a
        // `contains_key` on the qualified PURL misses — the exact false
        // "not installed" the retired resolver produced.
        let base_keyed = find_packages_for_purls(&partitioned, &options, true).await;
        assert!(
            !base_keyed.contains_key(&qualified),
            "a base-keyed lookup must NOT serve vendor: it keys by the base \
             PURL, so the qualified lookup falsely misses"
        );
    }

    #[tokio::test]
    async fn dispatch_find_empty_partition_yields_empty_map() {
        let tmp = tempfile::tempdir().unwrap();
        let empty: HashMap<Ecosystem, Vec<String>> = HashMap::new();
        let opts = local_options(tmp.path().to_path_buf());
        assert!(find_packages_for_purls(&empty, &opts, true)
            .await
            .is_empty());
        assert!(find_packages_for_rollback(&empty, &opts, true)
            .await
            .is_empty());
    }

    // ---- Maven/NuGet are first-class ecosystems ---------------------------
    //
    // Every ecosystem is crawled unconditionally in every flow. The observable
    // pin is the per-ecosystem `counts` map — a crawled-but-empty ecosystem
    // gets a `0` entry, so presence proves the crawler ran without needing
    // a real Maven repo / NuGet cache fixture.

    /// Every ecosystem must appear in `counts` unconditionally — guards
    /// against one being accidentally moved behind a runtime gate (the
    /// regression this test replaces: maven/nuget were env-gated).
    #[tokio::test]
    async fn crawl_all_includes_every_ecosystem_unconditionally() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, counts, _) = crawl_ecosystems(&local_options(tmp.path().to_path_buf()), None).await;
        for eco in [
            Ecosystem::Npm,
            Ecosystem::Pypi,
            Ecosystem::Cargo,
            Ecosystem::Gem,
            Ecosystem::Golang,
            Ecosystem::Maven,
            Ecosystem::Composer,
            Ecosystem::Nuget,
            Ecosystem::Deno,
        ] {
            assert!(
                counts.contains_key(&eco),
                "{eco:?} must be crawled unconditionally — no runtime gates"
            );
        }
    }

    /// The vendor engine's reuse of scan's npm crawl is an oracle-equal
    /// substitute: over one tree (a hoisted dep, a nested duplicate, an
    /// alias install, a workspace member's own `node_modules`), the
    /// snapshot's roots and packages equal what the engine's own discovery
    /// and identity crawl find, and both lookups built on it answer
    /// exactly as the crawling ones do. A snapshot taken with other
    /// options is never used.
    #[tokio::test]
    async fn npm_crawl_snapshot_matches_the_crawls_it_replaces() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let write = |dir: &std::path::Path, name: &str, version: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(
                dir.join("package.json"),
                format!(r#"{{"name":"{name}","version":"{version}"}}"#),
            )
            .unwrap();
        };
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        write(&root.join("node_modules/foo"), "foo", "1.0.0");
        write(&root.join("node_modules/bar"), "bar", "2.0.0");
        write(
            &root.join("node_modules/bar/node_modules/foo"),
            "foo",
            "0.9.0",
        );
        write(&root.join("node_modules/@s/qux"), "@s/qux", "4.0.0");
        // `"lp": "npm:left-pad@1.3.0"` installs under the alias key.
        write(&root.join("node_modules/lp"), "left-pad", "1.3.0");
        write(&root.join("packages/app"), "app", "0.1.0");
        write(&root.join("packages/app/node_modules/baz"), "baz", "3.0.0");
        write(&root.join("packages/app/node_modules/foo"), "foo", "0.9.0");
        let options = local_options(root.to_path_buf());

        let (packages, counts, _, snapshot) = crawl_all_ecosystems_with_npm(&options).await;
        let npm_count = counts[&Ecosystem::Npm];
        let pairs = |pkgs: &[CrawledPackage]| -> Vec<(String, PathBuf)> {
            pkgs.iter()
                .map(|p| (p.purl.clone(), p.path.clone()))
                .collect()
        };
        assert_eq!(
            snapshot.roots,
            NpmCrawler::for_options(&options)
                .get_node_modules_paths(&options)
                .await
                .unwrap()
        );
        assert_eq!(
            pairs(snapshot.packages_for(&options).unwrap()),
            pairs(&NpmCrawler::for_options(&options).crawl_all(&options).await)
        );
        assert_eq!(pairs(&snapshot.packages), pairs(&packages[..npm_count]));
        assert!(snapshot.roots.len() >= 2, "roots={:?}", snapshot.roots);

        let purls: Vec<String> = [
            "pkg:npm/foo@1.0.0",
            "pkg:npm/foo@0.9.0",
            "pkg:npm/bar@2.0.0",
            "pkg:npm/baz@3.0.0",
            "pkg:npm/%40s/qux@4.0.0",
            "pkg:npm/left-pad@1.3.0",
            "pkg:npm/absent@9.9.9",
        ]
        .map(String::from)
        .to_vec();
        let partitioned = partition_purls(&purls, None);
        let crawled = find_packages_for_rollback(&partitioned, &options, true).await;
        let reused =
            find_packages_for_rollback_reusing(&partitioned, &options, true, Some(&snapshot)).await;
        assert_eq!(reused, crawled);
        assert!(crawled.contains_key("pkg:npm/baz@3.0.0"), "{crawled:?}");
        // The multi-copy twin keeps every copy, the member's nested one too.
        let all_crawled = find_all_packages_for_rollback(&partitioned, &options, true).await;
        let all_reused =
            find_all_packages_for_rollback_reusing(&partitioned, &options, true, Some(&snapshot))
                .await;
        assert_eq!(all_reused, all_crawled);
        assert!(
            all_crawled
                .get("pkg:npm/foo@0.9.0")
                .is_some_and(|paths| paths.len() == 2),
            "{all_crawled:?}"
        );
        // The resolver finds the alias install itself (#356).
        let left_pad = "pkg:npm/left-pad@1.3.0".to_string();
        assert_eq!(crawled.get(&left_pad), Some(&root.join("node_modules/lp")));

        let missing: Vec<&String> = purls.iter().filter(|p| !crawled.contains_key(*p)).collect();
        assert_eq!(missing, vec!["pkg:npm/absent@9.9.9"]);
        let lookup: Vec<&String> = missing.into_iter().chain([&left_pad]).collect();
        let by_crawl = npm_paths_by_identity(&options, &lookup).await;
        let by_snapshot =
            npm_paths_by_identity_in(snapshot.packages_for(&options).unwrap(), &lookup);
        assert_eq!(by_snapshot, by_crawl);
        assert_eq!(
            by_crawl.get("pkg:npm/left-pad@1.3.0"),
            Some(&vec![root.join("node_modules/lp")])
        );

        let elsewhere = local_options(root.join("packages/app"));
        assert!(snapshot.packages_for(&elsewhere).is_none());
        let app_purls = vec!["pkg:npm/foo@1.0.0".to_string()];
        let app_partitioned = partition_purls(&app_purls, None);
        assert_eq!(
            find_packages_for_rollback_reusing(&app_partitioned, &elsewhere, true, Some(&snapshot))
                .await,
            find_packages_for_rollback(&app_partitioned, &elsewhere, true).await,
            "a snapshot of another root must not answer for this one"
        );
        assert_eq!(
            find_all_packages_for_rollback_reusing(
                &app_partitioned,
                &elsewhere,
                true,
                Some(&snapshot)
            )
            .await,
            find_all_packages_for_rollback(&app_partitioned, &elsewhere, true).await,
            "a snapshot of another root must not answer for this one"
        );
    }

    /// Stage one installed package for EVERY ecosystem under `root`, the
    /// dir handed to all nine crawlers verbatim as `--global-prefix`. Each
    /// layout is the one that crawler's own global-prefix tests use, and
    /// they do not collide: a cargo crate dir has no `lib/` (so it is no
    /// gem), a gem dir has no `Cargo.toml`, a NuGet id dir carries its
    /// version as a child rather than a `-` suffix, and the jsr scope dir
    /// holds no package.json.
    fn stage_every_ecosystem(root: &std::path::Path) {
        let dir = |path: PathBuf| std::fs::create_dir_all(path).unwrap();
        let file = |path: PathBuf, body: String| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        };

        // npm: <root>/<name>/package.json
        for (name, version) in [("zeta", "1.0.0"), ("alpha", "2.0.0"), ("mid", "3.0.0")] {
            file(
                root.join(name).join("package.json"),
                format!(r#"{{"name":"{name}","version":"{version}"}}"#),
            );
        }
        // pypi: <root>/<name>-<version>.dist-info/METADATA
        for (name, version) in [("requests", "2.31.0"), ("attrs", "23.1.0")] {
            file(
                root.join(format!("{name}-{version}.dist-info"))
                    .join("METADATA"),
                format!("Name: {name}\nVersion: {version}\n"),
            );
        }
        // cargo: <root>/<name>-<version>/Cargo.toml
        for (name, version) in [("serde", "1.0.0"), ("anyhow", "1.0.75")] {
            file(
                root.join(format!("{name}-{version}")).join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
            );
        }
        // gem: <root>/<name>-<version>/ verified by a .gemspec (a `lib/`
        // would also make NuGet's legacy `<Name>.<Version>` reading of the
        // same dir stick).
        file(
            root.join("rgem-2.0.0").join("rgem.gemspec"),
            "Gem::Specification.new\n".to_string(),
        );
        // golang: <root>/<host>/<path>@<version>/
        dir(root.join("example.com").join("gomod@v1.2.3"));
        // maven: <root>/<group path>/<artifact>/<version>/<artifact>-<version>.pom
        file(
            root.join("org")
                .join("example")
                .join("mlib")
                .join("4.0.0")
                .join("mlib-4.0.0.pom"),
            "<project><groupId>org.example</groupId>\
             <artifactId>mlib</artifactId><version>4.0.0</version></project>"
                .to_string(),
        );
        // composer: the prefix IS the vendor dir — its metadata plus the
        // install dir, which crawl_all requires to exist.
        dir(root.join("acme").join("phplib"));
        file(
            root.join("composer").join("installed.json"),
            serde_json::json!({"packages": [{"name": "acme/phplib", "version": "3.0.0"}]})
                .to_string(),
        );
        // nuget: <root>/<id>/<version>/ verified by a lib/
        dir(root.join("nugetlib").join("5.0.0").join("lib"));
        // deno (jsr): <root>/@<scope>/<name>/<version>/
        dir(root.join("@denoscope").join("jsrlib").join("6.0.0"));
    }

    /// A crawl scoped to some ecosystems runs only their crawlers — a
    /// skipped one leaves no `counts` entry, the pin that it never ran —
    /// and yields exactly the full crawl's packages of those ecosystems,
    /// in the full crawl's order, with the full crawl's counts. Scoped to
    /// every ecosystem (or `None`) it IS the full crawl. The npm snapshot
    /// exists exactly when npm was crawled.
    #[tokio::test(flavor = "multi_thread")]
    async fn scoped_crawl_is_the_full_crawl_filtered_to_its_ecosystems() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        stage_every_ecosystem(root);
        let options = CrawlerOptions {
            cwd: root.to_path_buf(),
            global: false,
            global_prefix: Some(root.to_path_buf()),
        };
        let key = |p: &CrawledPackage| (p.purl.clone(), p.path.clone());
        let (full, full_counts, _, full_snapshot) = crawl_all_ecosystems_with_npm(&options).await;
        assert_eq!(full_counts.len(), Ecosystem::all().len());

        let every: Vec<String> = Ecosystem::all()
            .iter()
            .map(|e| e.cli_name().to_string())
            .collect();
        let mut scopes: Vec<Vec<String>> = every.iter().map(|e| vec![e.clone()]).collect();
        scopes.push(vec!["maven".into(), "npm".into()]);
        scopes.push(vec!["pypi".into(), "deno".into(), "gem".into()]);
        scopes.push(every.clone());
        for scope in &scopes {
            let selected = |eco: &Ecosystem| scope.iter().any(|name| name == eco.cli_name());
            let (packages, counts, _, snapshot) =
                crawl_ecosystems_with_npm(&options, Some(scope)).await;
            let expected: Vec<_> = full
                .iter()
                .filter(|p| Ecosystem::from_purl(&p.purl).is_some_and(|e| selected(&e)))
                .map(key)
                .collect();
            assert_eq!(
                packages.iter().map(key).collect::<Vec<_>>(),
                expected,
                "{scope:?}"
            );
            let expected_counts: HashMap<Ecosystem, usize> = full_counts
                .iter()
                .filter(|(eco, _)| selected(eco))
                .map(|(eco, n)| (*eco, *n))
                .collect();
            assert_eq!(counts, expected_counts, "{scope:?}");
            assert_eq!(
                snapshot.is_some(),
                scope.iter().any(|name| name == "npm"),
                "{scope:?}"
            );
            if let Some(snapshot) = snapshot {
                assert_eq!(snapshot.roots, full_snapshot.roots, "{scope:?}");
                assert_eq!(
                    snapshot.packages.iter().map(key).collect::<Vec<_>>(),
                    full_snapshot.packages.iter().map(key).collect::<Vec<_>>(),
                    "{scope:?}"
                );
            }
        }

        let (unscoped, unscoped_counts, _) = crawl_ecosystems(&options, None).await;
        assert_eq!(
            unscoped.iter().map(key).collect::<Vec<_>>(),
            full.iter().map(key).collect::<Vec<_>>()
        );
        assert_eq!(unscoped_counts, full_counts);
    }

    /// The concurrent crawl must yield exactly the serial run's packages,
    /// in the fixed ecosystem order, with the same counts. A
    /// `--global-prefix` root is handed to every crawler verbatim, so one
    /// polyglot dir exercises every ecosystem at once — and it has to:
    /// an ecosystem that finds nothing contributes nothing to the
    /// concatenation, so its POSITION in the consumption array is
    /// unobservable and a reordering would ship silently. That order is
    /// shipped behavior: `scan` chunks the crawl-ordered purls into
    /// batches, so it decides batch composition, the `API batch N of M failed`
    /// warning text and order, and `last_batch_error`.
    #[tokio::test(flavor = "multi_thread")]
    async fn crawl_all_ecosystems_matches_serial_order() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        stage_every_ecosystem(root);
        let options = CrawlerOptions {
            cwd: root.to_path_buf(),
            global: false,
            global_prefix: Some(root.to_path_buf()),
        };

        let (packages, counts, _) = crawl_ecosystems(&options, None).await;

        let mut serial: Vec<CrawledPackage> = Vec::new();
        let mut serial_counts: HashMap<Ecosystem, usize> = HashMap::new();
        macro_rules! serial {
            ($eco:expr, $pkgs:expr) => {{
                let pkgs = $pkgs;
                serial_counts.insert($eco, pkgs.len());
                serial.extend(pkgs);
            }};
        }
        serial!(
            Ecosystem::Npm,
            NpmCrawler::for_options(&options).crawl_all(&options).await
        );
        serial!(
            Ecosystem::Pypi,
            PythonCrawler::new().crawl_all(&options).await
        );
        serial!(Ecosystem::Cargo, CargoCrawler.crawl_all(&options).await);
        serial!(Ecosystem::Gem, RubyCrawler.crawl_all(&options).await);
        serial!(Ecosystem::Golang, GoCrawler.crawl_all(&options).await);
        serial!(Ecosystem::Maven, MavenCrawler.crawl_all(&options).await);
        serial!(
            Ecosystem::Composer,
            ComposerCrawler.crawl_all(&options).await
        );
        serial!(Ecosystem::Nuget, NuGetCrawler.crawl_all(&options).await);
        serial!(Ecosystem::Deno, DenoCrawler.crawl_all(&options).await);

        let key = |p: &CrawledPackage| (p.purl.clone(), p.path.clone());
        assert_eq!(
            packages.iter().map(key).collect::<Vec<_>>(),
            serial.iter().map(key).collect::<Vec<_>>()
        );
        assert_eq!(counts, serial_counts);
        // Non-vacuous for EVERY ecosystem, or the ones that found nothing
        // are pinned only by this test's own copy of the order.
        for eco in [
            Ecosystem::Npm,
            Ecosystem::Pypi,
            Ecosystem::Cargo,
            Ecosystem::Gem,
            Ecosystem::Golang,
            Ecosystem::Maven,
            Ecosystem::Composer,
            Ecosystem::Nuget,
            Ecosystem::Deno,
        ] {
            assert!(
                counts.get(&eco).is_some_and(|&n| n >= 1),
                "{eco:?} found nothing — its position is unobservable: {counts:?}"
            );
        }
        assert!(counts[&Ecosystem::Npm] >= 3, "{counts:?}");
        assert!(counts[&Ecosystem::Pypi] >= 2, "{counts:?}");
    }

    /// Deno is the ONE dispatch branch no other test drives end-to-end
    /// (lcov: every other ecosystem's `scan_ecosystem!` invocation has
    /// executed, deno's never has). Stage the JSR cache layout
    /// `<root>/@<scope>/<name>/<version>/` and resolve a `pkg:jsr/` PURL
    /// through the full dispatch — partition → `get_jsr_cache_paths`
    /// (returns `global_prefix` verbatim) → `find_by_purls` → merge.
    /// `silent = false` also executes the "Using Deno JSR cache at:"
    /// banner branch for the deno invocation.
    #[tokio::test]
    async fn dispatch_find_deno_global_prefix_resolves_jsr_purl() {
        let tmp = tempfile::tempdir().unwrap();
        // JSR cache layout: <root>/@scope/name/version/ (scope keeps '@').
        let pkg_dir = tmp.path().join("@std").join("path").join("0.220.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("mod.ts"), b"export default 1;").unwrap();

        let purl = "pkg:jsr/@std/path@0.220.0".to_string();
        let partitioned = partition_purls(std::slice::from_ref(&purl), None);
        // `pkg:jsr/` is the one PURL type whose token differs from its
        // cli_name — it must partition to Ecosystem::Deno, not vanish.
        assert_eq!(partitioned.len(), 1);
        assert_eq!(partitioned.get(&Ecosystem::Deno), Some(&vec![purl.clone()]));

        let options = CrawlerOptions {
            cwd: tmp.path().to_path_buf(),
            global: false,
            global_prefix: Some(tmp.path().to_path_buf()),
        };

        let out = find_packages_for_purls(&partitioned, &options, false).await;
        assert_eq!(
            out.get(&purl),
            Some(&pkg_dir),
            "deno dispatch must resolve the jsr PURL to its cache dir"
        );

        // Deno is wired to `merge_first_wins` on the ROLLBACK path too (it
        // has no release variants), so the same verbatim key must resolve.
        // A refactor routing deno through `merge_qualified` would drop the
        // key (the crawler echoes the verbatim input PURL, and rollback's
        // qualified fan-out only re-keys stripped bases) — caught here.
        let rb = find_packages_for_rollback(&partitioned, &options, false).await;
        assert_eq!(
            rb.get(&purl),
            Some(&pkg_dir),
            "deno rollback dispatch must keep the verbatim jsr key"
        );
    }

    /// The `!silent` banner branch — "Using <label> at: <prefix>", printed
    /// on global/global-prefix runs (`apply --global` shows it). Drive it
    /// for all eight labeled ecosystems
    /// (pypi's label is "" — deliberately suppressed) and pin the real
    /// output contract: an empty prefix resolves NOTHING, so the banner
    /// path must not fabricate phantom mappings. Every crawler's
    /// `get_paths` returns `global_prefix` verbatim (verified per-crawler),
    /// so no env vars are consulted and no serial guard is needed.
    #[tokio::test]
    async fn dispatch_global_prefix_nonsilent_prints_using_banner_for_labeled_ecosystems() {
        for purl in [
            "pkg:npm/foo@1.0.0",
            "pkg:cargo/foo@1.0.0",
            "pkg:gem/foo@1.0.0",
            "pkg:golang/example.com/foo@v1.0.0",
            "pkg:maven/org.example/foo@1.0.0",
            "pkg:composer/vendor/foo@1.0.0",
            "pkg:nuget/Foo@1.0.0",
            "pkg:jsr/@std/foo@1.0.0",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let options = CrawlerOptions {
                cwd: tmp.path().to_path_buf(),
                global: false,
                global_prefix: Some(tmp.path().to_path_buf()),
            };
            let partitioned = partition_purls(&[purl.to_string()], None);
            assert_eq!(
                partitioned.len(),
                1,
                "{purl} must partition to exactly one ecosystem"
            );
            let out = find_packages_for_purls(&partitioned, &options, false).await;
            assert!(
                out.is_empty(),
                "empty global prefix must resolve nothing for {purl}, got {out:?}"
            );
        }
    }

    /// The PURL-lookup path (`find_all_packages_for_purls`, the dispatch
    /// behind every resolver) must resolve a maven package from a local
    /// repository with no env opt-in of any kind.
    #[tokio::test]
    #[serial_test::serial(maven_repo_env)]
    async fn find_packages_resolves_maven_without_any_opt_in() {
        let tmp = tempfile::tempdir().unwrap();

        // Minimal local Maven repository layout the crawler recognizes:
        // <repo>/org/example/foo/1.0.0/foo-1.0.0.pom (+ project marker).
        std::fs::write(tmp.path().join("pom.xml"), "<project></project>\n").unwrap();
        let artifact_dir = tmp
            .path()
            .join("m2repo")
            .join("org")
            .join("example")
            .join("foo")
            .join("1.0.0");
        std::fs::create_dir_all(&artifact_dir).unwrap();
        std::fs::write(artifact_dir.join("foo-1.0.0.pom"), "<project/>").unwrap();
        std::env::set_var("MAVEN_REPO_LOCAL", tmp.path().join("m2repo"));

        let purl = "pkg:maven/org.example/foo@1.0.0".to_string();
        let partitioned = partition_purls(std::slice::from_ref(&purl), None);
        let opts = local_options(tmp.path().to_path_buf());

        let out = find_packages_for_purls(&partitioned, &opts, true).await;
        std::env::remove_var("MAVEN_REPO_LOCAL");
        assert_eq!(
            out.get(&purl),
            Some(&artifact_dir),
            "maven lookup must resolve without any experimental opt-in"
        );
    }
}
