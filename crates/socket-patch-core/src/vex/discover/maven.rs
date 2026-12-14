//! Maven — the root `pom.xml` (and, when it heads a reactor, every pom of
//! the reactor), plus `.mvn/maven.config` +
//! `.mvn/checksums/checksums.sha256` for the hosted integrity pin.
//!
//! Maven has no lockfile: both Socket wirings live in `pom.xml`, and in both
//! the `<repository>` names the patch uuid while the artifact identity comes
//! from somewhere else. The hosted version suffix ties a pin to its
//! repository by an 8-hex uuid prefix only, so a pin is attributed only
//! when exactly ONE Socket repository's uuid starts with it; anything
//! ambiguous (two matching repositories, a suffix-less pin) is not a ref.
//!
//! ## Hosted (`patch::redirect::rewrite_maven_pom`)
//!
//! The fail-closed rewrite pins the dependency's `<version>` (the literal,
//! or an added `<dependencyManagement>` entry for a transitive) to
//! `<base>-socket.<hex8>` — a version that exists ONLY on the Socket repo —
//! and inserts
//!
//! ```xml
//! <repository>
//!   <id>socket-patch-<uuid></id>
//!   <url>https://patch.socket.dev/patch-registry/maven/<token>/<uuid>/maven2</url>
//!   …
//! ```
//!
//! The `<repository>` is a DEFINITION: it ties the uuid to no artifact (the
//! module docs' rule 10). A ref needs the PIN, a dependency version whose
//! `-socket.<hex8>` suffix matches the first 8 hex of exactly ONE such
//! repository's uuid; the ref's purl is `pkg:maven/<g>/<a>@<base>` (the
//! replaced version). R6 — the tie is only 32 bits, so every ambiguity is a
//! [`DIAG_REF_UNATTRIBUTABLE`] and no ref: a pin matching zero or several
//! repositories, a repository tied to several packages, and a repository no
//! pin names (the LEGACY same-GAV fallback, fixture `no-suffix-fallback`:
//! the version stays the original and Maven may resolve it from Central).
//! The repository must carry BOTH identities, agreeing: the id
//! `socket-patch-<uuid>` ([`socket_patch_name_uuid`]) and a Socket-hosted
//! url ([`DiscoverCtx::hosted_uuid`]) — a hand-edited url whose uuid segment
//! was replaced by a placeholder would otherwise yield the uuid-shaped grant
//! token.
//!
//! A pin counts only where Maven resolves it: a direct `<dependency>`
//! literal version wins over `<dependencyManagement>`, so a managed Socket
//! pin shadowed by a direct plain version (or a GA declared with several
//! different effective versions) is diagnosed, not a ref.
//! A reactor (`<modules>` / `<subprojects>`, or Maven 4 subproject
//! discovery) is read whole ([`extract_hosted_reactor`]): its pins sit in
//! the poms of the modules that select the patched version, and the patch
//! is attested only when every module that resolves the base version is
//! reached by one. A reactor whose poms cannot all be read falls back to
//! its root pom: a pin there stays a ref (rollback / remove find it) but
//! marked unattested, since a module's own literal `<version>` overrides
//! it (#261). A `${property}` version is
//! interpolated through every property it names (at most 16 deep; a cycle
//! or an undefined name never resolves to a pin) twice: as the pom spells
//! it (the root `<properties>`, what the rewriter writes and rolls back)
//! and as the build resolves it (`.mvn/maven.config`'s `-D` user
//! properties first, Maven's order). A Socket version only the build
//! config supplies is diagnosed, never a ref (hosted mode never writes
//! one; rollback / remove never edit `.mvn/maven.config`).
//!
//! Every pin is then weighed by [`bypasses`], and each way the build may
//! resolve something else keeps the ref but marks it unattested:
//! - an executable classifier copy (anything but `sources` / `javadoc`),
//!   live or in a profile, at another version or none in this pom;
//! - a `<profiles>` declaration of the main jar at another version (a
//!   profile's `<dependencyManagement>` only where management governs the
//!   pin); every profile counts, as vendored mode treats every profile
//!   as live;
//! - profile `<properties>` (any combination of profiles) that move the
//!   pin's `${property}` version, or a `${property}` groupId / artifactId
//!   so the pin names another package or another declaration names this
//!   one (a coordinate property this pom cannot resolve may name
//!   anything);
//! - a `-D` user property that moves the pin's `${property}` version.
//!
//! A pin only `<dependencyManagement>` carries, for a GA the root pom does
//! not declare itself, governs whatever declaration the build inherits, so
//! it is weighed against the parent poms ([`Ancestors`]). Maven merges a
//! parent's `<dependencies>` into the child and management fills in only a
//! dependency that declares no version (Maven 3.9.16: with the parent
//! declaring the GA at a literal version the build lists the upstream jar
//! and never asks for the patched one; with the parent's declaration
//! unversioned, or the root declaring the GA itself, it asks for the
//! patched one). The chain is followed through the checkout
//! (`<relativePath>`, default `../pom.xml`, a pom that is the named
//! parent):
//! - a parent pom (or one above it, or a profile of either) declaring the
//!   GA with a version keeps the ref but marks it unattested
//!   ([`UnattestedKind::MavenParentDeclares`]);
//! - the nearest parent declaring it with no version, or a chain read to
//!   its end that never does, leaves the pin as it is;
//! - a parent that cannot be read (resolved from a repository:
//!   `<relativePath/>`, no pom at the relative path or another project's;
//!   outside the repository; unparseable) may or may not: the ref then
//!   never takes the lockfile basis (`integrity_required`, no pin), so it
//!   attests only from the copy of the patched version a build resolved.
//!
//! Integrity: when the pom sha256 was known the rewriter also writes Maven
//! Trusted Checksums — `.mvn/checksums/checksums.sha256` lines
//! `<sha256>  <g-path>/<a>/<v>/<a>-<v>.jar` under the SUFFIXED version, made
//! effective by `-Daether.artifactResolver.postProcessor.trustedChecksums=true`
//! in `.mvn/maven.config`. That jar line becomes
//! [`LockIntegrity::Sha256Hex`] only while the pin is known to be enforced
//! ([`crate::formats::maven::trusted_checksums::enforcement`]: every
//! setting hosted writes, read as Maven 3.9+ reads `maven.config`, and a
//! directory spelling the Maven the project declares reads; a project that
//! declares no Maven is known to enforce only the spelling every enforcing
//! Maven reads, `${session.rootDirectory}`).
//! `integrity_required` is FALSE (but for a managed pin under an unread
//! parent, above): the rewriter writes checksums only when both hashes are
//! known, and the suffixed version itself is the fail-closed pin (no other
//! repository serves it; the Socket repository is `checksumPolicy=fail`).
//!
//! ## Vendored, pre-v5 (the retired single-pom backend)
//!
//! Ledgers written before v5 still carry this wiring until `vendor
//! --revert` (vendoring such a root is refused as `legacy_maven_root`); v5
//! vendors every pom root through the JVM planner instead, whose suffixed
//! pins are attributed through its ledger only (a suffixed pin whose tree
//! is committed under `.socket/vendor/maven2` is no ref here). The retired
//! backend inserted
//! `<id>socket-patch-vendor-<uuid></id>` +
//! `<url>file://${project.basedir}/.socket/vendor/maven/<uuid></url>` and
//! leaves the dependency at its ORIGINAL version, so the GAV lives only in
//! the committed maven2 tree: `.socket/vendor/maven/<uuid>/<g-path>/<a>/<v>/
//! <a>-<v>.jar` (via [`sweep_vendor_dirs`]; exactly one jar, else
//! unattributable). The `${project.basedir}/` (or deprecated `${basedir}/`)
//! prefix is stripped exactly before [`vendor_uuid_dir`] — an absolute or
//! `../` url is not this project's tree. The id and url uuids must agree. The
//! jar's `.sha1` sidecar must match it: the repository is
//! `checksumPolicy=fail`, so a stale or missing sidecar makes Maven skip the
//! vendored copy for the next repository ([`DIAG_REF_INVALID`], no ref). A
//! pom that pins the GA to a DIFFERENT literal version than the vendored one
//! no longer consumes the artifact → [`DIAG_REF_INVALID`], no ref.
//!
//! ## Scope
//!
//! Comments are ignored. `<repository>` elements inside
//! `<pluginRepositories>` / `<distributionManagement>` (plugin resolution,
//! deploy targets) and dependencies inside `<build>` / `<reporting>`
//! (plugin classpaths) are not project resolution and are skipped silently;
//! `<profiles>` are only read when activated, so a Socket repository or pin
//! there is diagnosed, never a ref (a profile that bypasses a live pin
//! withholds its attestation, [`bypasses`]). Outside a reactor, submodule
//! poms are not read, and parent poms only for what they declare of a
//! managed pin's GA ([`Ancestors`]): a Socket repository or pin in one is
//! not wiring here.
//! Gradle builds are discovered by
//! `gradle.rs` (the hosted index) and the vendored JVM backend's own
//! probes.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    maven_purl, names_vendor_dir, socket_patch_name_uuid, vendor_ref, vendor_uuid_dir, DiscoverCtx,
    Discovery, PatchedRef, UnattestedKind, WiringMode, DIAG_LOCKFILE_UNPARSEABLE, DIAG_REF_INVALID,
    DIAG_REF_UNATTRIBUTABLE,
};
use crate::formats::maven::{
    classpath_copy, is_executable_variant, is_main_jar, is_maven_coordinate, is_maven_version_text,
    is_variant, management_key, maven_config_properties, may_name, may_shadow, parse_pom_with,
    split_socket_version, variant_label, MovedBy, Pom, PomDep, PomRepo,
};
use crate::patch::redirect::{MVN_CHECKSUMS, MVN_CONFIG, MVN_WRAPPER_PROPERTIES};
use crate::vendor::jvm::layout;
use crate::vendor::jvm::maven_reactor::{pom_model, PomDecl, PomParent};
use crate::vendor::lock_inventory::LockIntegrity;
use crate::vendor::maven_repo::{sha1_sidecar_matches, VENDOR_REPO_URL_PREFIX};
use crate::vendor::path::{sweep_vendor_dirs, VENDOR_DIR};

const POM: &str = "pom.xml";
/// The project-root prefixes a vendored repository url may carry
/// (`vendor_maven` writes the first).
const BASEDIR_PREFIXES: &[&str] = &[
    VENDOR_REPO_URL_PREFIX,
    "file:${project.basedir}/",
    "file://${basedir}/",
    "file:${basedir}/",
];

pub(crate) async fn extract(ctx: &DiscoverCtx<'_>, out: &mut Discovery) {
    let Some(raw) = ctx.read_text(POM, out).await else {
        return;
    };
    // `.mvn/maven.config`'s `-D` user properties win over the pom's own
    // when Maven interpolates a coordinate or a version.
    let config = ctx.read_text(MVN_CONFIG, out).await;
    let user_properties = match &config {
        Some(config) => maven_config_properties(config),
        None => BTreeMap::new(),
    };
    let pom = match parse_pom_with(&raw, &user_properties) {
        Ok(pom) => pom,
        Err(e) => {
            out.diag(
                DIAG_LOCKFILE_UNPARSEABLE,
                POM,
                format!("{POM} is not a readable Maven pom: {e}"),
            );
            return;
        }
    };

    let mut hosted: BTreeMap<String, String> = BTreeMap::new(); // uuid -> url
    let mut vendored: BTreeSet<String> = BTreeSet::new();
    for repo in &pom.repos {
        match classify_repo(ctx, repo, out) {
            RepoKind::Hosted { uuid, url } => {
                hosted.entry(uuid).or_insert(url);
            }
            RepoKind::Vendored { uuid } => {
                vendored.insert(uuid);
            }
            RepoKind::NotOurs => {}
        }
    }

    // The project as the hosted rewriter reads it: every pom of a reactor,
    // and each parent pom one inherits from inside the checkout. Hosted
    // wiring may sit in any of them, so whenever there is more than the
    // root pom they are read together. A pom of the reactor that cannot
    // be read is left out: the pins of the others are still refs, and
    // none is attested. Only a root pom the reactor reader cannot parse
    // falls back to the single-pom reading below.
    use crate::vendor::jvm::maven_reactor::{heads_reactor_in, read_reactor, HostedReactor};
    // A pom that is there but is not UTF-8 text is reported as unreadable
    // (as the root pom is), and stands as a pom of the reactor that could
    // not be read: it may hold a pin, or declare the base version.
    let undecodable = std::sync::Mutex::new(Vec::new());
    let texts = read_reactor(&ctx.view, &raw, config.as_deref(), |rel| {
        let undecodable = &undecodable;
        async move {
            match ctx.read_text_quiet(&rel).await {
                Ok(text) => text,
                Err(why) => {
                    undecodable
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push((rel, why));
                    None
                }
            }
        }
    })
    .await;
    let mut undecodable = undecodable
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    undecodable.sort();
    for (rel, why) in &undecodable {
        out.diag(
            super::DIAG_LOCKFILE_UNREADABLE,
            rel,
            format!("cannot read {rel}: {why}"),
        );
    }
    let undecodable: Vec<String> = undecodable
        .into_iter()
        .map(|(rel, _)| format!("{rel} is there but is not UTF-8 text"))
        .collect();
    let heads_reactor = heads_reactor_in(&ctx.view, &raw, config.as_deref()).await;
    let reactor = {
        let read = |rel: &str| texts.get(rel).map(|text| text.clone().into_bytes());
        let list = |dir: &str| crate::patch::redirect::gradle::key_list(&texts, dir);
        HostedReactor::read_what_is_there(&read, &list)
    };
    match reactor {
        Ok((reactor, unread)) if heads_reactor || reactor.scope().len() > 1 => {
            // (The undecodable pom first: the reader below only knows that
            // it found no pom there.)
            let unread: Vec<String> = undecodable.iter().cloned().chain(unread).collect();
            extract_hosted_reactor(
                ctx,
                (&reactor, &unread),
                &texts,
                config.as_deref(),
                &user_properties,
                &hosted,
                out,
            )
            .await;
        }
        reactor => {
            let unread = reactor.err().filter(|_| heads_reactor).map(|refusal| {
                refusal
                    .detail
                    .strip_prefix("reason: ")
                    .unwrap_or(&refusal.detail)
                    .to_string()
            });
            let unread = undecodable.first().cloned().or(unread);
            extract_hosted(
                ctx,
                (&raw, &pom),
                &hosted,
                unread.as_deref(),
                config.as_deref(),
                out,
            )
            .await;
        }
    }
    if !vendored.is_empty() {
        extract_vendored(ctx, &pom.deps, &vendored, out).await;
    }
}

// ── hosted ───────────────────────────────────────────────────────────────

async fn extract_hosted(
    ctx: &DiscoverCtx<'_>,
    (raw, pom): (&str, &Pom),
    hosted: &BTreeMap<String, String>,
    unread_reactor: Option<&str>,
    config: Option<&str>,
    out: &mut Discovery,
) {
    // uuid -> the (purl, g, a, suffixed version) pins that tie to it.
    let mut ties: BTreeMap<&str, BTreeSet<(String, String, String, String)>> = BTreeMap::new();
    // The parent poms, read once, and only for a pin they could override.
    let mut ancestors: Option<Ancestors> = None;
    // The uuids whose pin an unread parent pom may override.
    let mut unread_parent: BTreeSet<&str> = BTreeSet::new();

    for dep in &pom.deps {
        if dep.in_profile
            && dep
                .version
                .as_deref()
                .and_then(split_socket_version)
                .is_some()
        {
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                POM,
                format!(
                    "{POM}: {}:{} <version>{}</version> is inside <profiles>, which Maven \
                     reads only when that profile is active",
                    dep.group,
                    dep.artifact,
                    dep.version.as_deref().unwrap_or_default()
                ),
            );
        }
    }

    // A Socket version only a `-D` user property supplies is no pom.xml
    // wiring: hosted mode never writes one, and rollback / remove never
    // edit `.mvn/maven.config`.
    let mut reported = BTreeSet::new();
    for dep in pom.deps.iter().filter(|d| !d.in_profile) {
        // A pom spelling that is itself a Socket pin is pom.xml wiring:
        // pin detection keeps its ref and reports the -D override
        // (`MavenConfigOverride`) instead.
        let Some(built) = dep.build_version.as_deref().filter(|v| {
            split_socket_version(v).is_some()
                && dep
                    .version
                    .as_deref()
                    .and_then(split_socket_version)
                    .is_none()
        }) else {
            continue;
        };
        // Once per GA and version: its managed entry and classifier copies
        // spell the same property.
        if !reported.insert((dep.group.clone(), dep.artifact.clone(), built.to_string())) {
            continue;
        }
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            POM,
            format!(
                "{POM}: {}:{} <version>{}</version> is the Socket version {built} only through \
                 a -D user property in {MVN_CONFIG}, which hosted mode never writes and \
                 rollback / remove never edit; it is not {POM} wiring",
                dep.group,
                dep.artifact,
                dep.version.as_deref().unwrap_or_default(),
            ),
        );
    }

    for (group, artifact) in hosted_pin_candidates(&pom.deps) {
        let versions = &ga_versions(&pom.deps, group, artifact, pom_version);
        let socket_pins: BTreeSet<&str> = versions
            .direct
            .iter()
            .chain(&versions.managed)
            .map(String::as_str)
            .filter(|v| split_socket_version(v).is_some())
            .collect();
        if socket_pins.is_empty() {
            continue;
        }
        let ga = format!("{group}:{artifact}");
        if !is_maven_coordinate(group) || !is_maven_coordinate(artifact) {
            out.diag(
                DIAG_REF_INVALID,
                POM,
                format!("{POM}: {ga:?} is not a usable Maven groupId:artifactId"),
            );
            continue;
        }
        let effective = versions.effective();
        let pinned = match effective.iter().collect::<Vec<_>>().as_slice() {
            [only] if split_socket_version(only).is_some() => (*only).clone(),
            _ => {
                out.diag(
                    DIAG_REF_INVALID,
                    POM,
                    format!(
                        "{POM}: {ga} carries the Socket {} {socket_pins:?} but Maven \
                         resolves {effective:?} (a direct <version> overrides \
                         <dependencyManagement>)",
                        if socket_pins.len() == 1 {
                            "version"
                        } else {
                            "versions"
                        },
                    ),
                );
                continue;
            }
        };
        let (base, hex8) = split_socket_version(&pinned).expect("`pinned` was matched as suffixed");
        let Some(purl) =
            maven_purl(group, artifact, base).filter(|_| is_maven_version_text(&pinned))
        else {
            out.diag(
                DIAG_REF_INVALID,
                POM,
                format!("{POM}: {ga} <version>{pinned}</version> is not a usable Maven version"),
            );
            continue;
        };
        let candidates: Vec<&str> = hosted
            .keys()
            .map(String::as_str)
            .filter(|uuid| uuid.starts_with(hex8))
            .collect();
        // A JVM-backend pin: its committed maven2 tree serves it.
        let jvm_tree = candidates.is_empty()
            && ctx
                .exists(&format!(
                    "{}/{}",
                    layout::MAVEN2_TREE,
                    layout::artifact_path(group, artifact, &pinned, None, "jar")
                ))
                .await;
        match candidates.as_slice() {
            [uuid] => {
                // The pin of a reactor root whose modules cannot be read
                // stays a ref (rollback, remove and list must still find
                // it) but is never attested: a module's own <version>,
                // unread here, overrides it (#261).
                if let Some(why) = unread_reactor {
                    out.unattested(
                        &purl,
                        uuid,
                        POM,
                        format!(
                            "{POM} heads a multi-module reactor (<modules>/<subprojects>, or \
                             Maven 4 subproject discovery) whose poms cannot all be read \
                             ({why}), and a module's own <version> of {ga} overrides this root \
                             pin"
                        ),
                        UnattestedKind::MavenReactorRoot,
                    );
                }
                for (kind, detail) in bypasses(&pom.deps, group, artifact, &pinned, Wiring::Hosted)
                {
                    out.unattested(&purl, uuid, POM, detail, kind);
                }
                // A pin this pom does not carry on a declaration of its own
                // governs whatever declaration the build inherits: a parent
                // pom's, when one declares the GA.
                if !declared_here(&pom.deps, group, artifact) {
                    if ancestors.is_none() {
                        ancestors = Some(Ancestors::load(ctx, raw).await);
                    }
                    let inherited = ancestors
                        .as_ref()
                        .map_or(Inherited::Clear, |a| a.inherited(group, artifact));
                    match inherited {
                        Inherited::Clear => {}
                        Inherited::Declared { file, version } => out.unattested(
                            &purl,
                            uuid,
                            POM,
                            format!(
                                "{POM}: {ga} is pinned to {pinned} only through \
                                 <dependencyManagement>, but {file}, which this pom inherits \
                                 from, declares it with <version>{version}</version>: Maven \
                                 builds an inherited dependency at the version its declaration \
                                 carries, so the build resolves that version, not the patch. \
                                 Declare {ga} in this pom's <dependencies> with no <version> \
                                 (the pin then governs it), or drop the <version> from that \
                                 declaration"
                            ),
                            UnattestedKind::MavenParentDeclares,
                        ),
                        Inherited::Unread => {
                            unread_parent.insert(uuid);
                        }
                    }
                }
                ties.entry(*uuid).or_default().insert((
                    purl,
                    group.to_string(),
                    artifact.to_string(),
                    pinned.clone(),
                ));
            }
            [] if jvm_tree => {}
            [] => out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                POM,
                format!(
                    "{POM}: {ga} <version>{pinned}</version> carries a Socket patch suffix but no \
                     socket-patch-<uuid> repository's uuid starts with {hex8}"
                ),
            ),
            several => out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                POM,
                format!(
                    "{POM}: {ga} <version>{pinned}</version> matches several Socket patch \
                     repositories ({}); the 8-hex suffix cannot tell which one serves it",
                    several.join(", ")
                ),
            ),
        }
    }

    let mut checksums: Option<BTreeMap<String, String>> = None;
    for (uuid, url) in hosted {
        let Some(pins) = ties.get(uuid.as_str()) else {
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                POM,
                format!(
                    "{POM}: repository socket-patch-{uuid} is tied to no dependency (no \
                     <version> carries the -socket.{} suffix; a same-GAV repository cannot be \
                     attributed to an artifact)",
                    &uuid[..8]
                ),
            );
            continue;
        };
        let [(purl, group, artifact, pinned)] = pins.iter().collect::<Vec<_>>()[..] else {
            let purls: Vec<&str> = pins.iter().map(|(p, ..)| p.as_str()).collect();
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                POM,
                format!(
                    "{POM}: repository socket-patch-{uuid} is pinned by several packages \
                     ({}); a Socket patch repository serves exactly one artifact",
                    purls.join(", ")
                ),
            );
            continue;
        };
        if checksums.is_none() {
            checksums = Some(trusted_checksums(ctx, config, raw, out).await);
        }
        let jar = layout::artifact_path(group, artifact, pinned, None, "jar");
        let integrity = checksums
            .as_ref()
            .and_then(|c| c.get(&jar))
            .map(|hex| LockIntegrity::Sha256Hex(hex.clone()));
        // A parent pom that is not in the checkout may declare the GA with
        // a version of its own, which the pin would not replace. The pom
        // alone then proves nothing: the ref never takes the lockfile basis
        // (no pin, a pin required), so it attests only from the copy of the
        // patched version a build resolved.
        let unread = unread_parent.contains(uuid.as_str());
        out.push(PatchedRef::hosted(
            purl.clone(),
            uuid.clone(),
            POM,
            Some(url),
            integrity.filter(|_| !unread),
            unread,
        ));
    }
}

// ── hosted, in a reactor ─────────────────────────────────────────────────

/// The hosted pins of a reactor, or of a single pom that inherits from a
/// parent pom inside the checkout (the reactor planner's wiring,
/// `HostedReactor::plan`): read from every pom the planner reads, since a
/// pin sits in the pom of the modules that select the patched version, a
/// declaration is rewritten where it stands, and a `${property}` version
/// may be wired through the property in another pom. The `<repository>` (in the local
/// root a wired pom inherits from) names the patch uuid; a pin's comment
/// names it too, and any other suffixed version is tied to it by its
/// 8-hex suffix, as in a single pom.
///
/// Every pom that carries part of the wiring is a ref's file (rollback and
/// remove undo each). The patch is attested only when every module that
/// resolves the base version, or may, is reached by a pin or a declaration
/// of the patch, and no declaration may still build the base version
/// ([`HostedReactor::unattestable`](crate::vendor::jvm::maven_reactor::HostedReactor::unattestable),
/// the rule vendored mode attests by). What Maven selects is read from the
/// local Maven repository, on disk only: in memory, a module the wiring
/// does not reach withholds the attestation.
async fn extract_hosted_reactor(
    ctx: &DiscoverCtx<'_>,
    (reactor, unread): (&crate::vendor::jvm::maven_reactor::HostedReactor, &[String]),
    texts: &BTreeMap<String, String>,
    config: Option<&str>,
    user_properties: &BTreeMap<String, String>,
    root_hosted: &BTreeMap<String, String>,
    out: &mut Discovery,
) {
    use crate::crawlers::maven_selection::MavenSelection;

    // uuid -> its repository's url, and the poms that declare it.
    let mut hosted: BTreeMap<String, (String, BTreeSet<String>)> = root_hosted
        .iter()
        .map(|(uuid, url)| {
            (
                uuid.clone(),
                (url.clone(), BTreeSet::from([POM.to_string()])),
            )
        })
        .collect();
    for rel in reactor.scope().iter().filter(|rel| *rel != POM) {
        let Some(Ok(pom)) = texts
            .get(rel)
            .map(|text| parse_pom_with(text, user_properties))
        else {
            continue;
        };
        for repo in pom.repos.iter().filter(|repo| !repo.in_profile) {
            let named = socket_patch_name_uuid(&repo.id, false);
            let Some(uuid) = ctx
                .hosted_uuid(&repo.url)
                .filter(|uuid| named.as_deref() == Some(uuid.as_str()))
            else {
                continue;
            };
            hosted
                .entry(uuid)
                .or_insert_with(|| (repo.url.clone(), BTreeSet::new()))
                .1
                .insert(rel.clone());
        }
    }

    let sites = reactor.sites();
    // uuid -> the (purl, g, a, suffixed version, poms) pins that tie to it.
    type Tie = (String, String, String, String, BTreeSet<String>);
    let mut ties: BTreeMap<String, Vec<Tie>> = BTreeMap::new();
    for site in sites {
        let ga = format!("{}:{}", site.group, site.artifact);
        let (base, hex8) =
            split_socket_version(&site.suffixed).expect("a site is at a suffixed version");
        let file = site.rels.iter().next().map_or(POM, String::as_str);
        let candidates: Vec<&String> = match &site.uuid {
            Some(uuid) => hosted.keys().filter(|hosted| *hosted == uuid).collect(),
            None => hosted
                .keys()
                .filter(|uuid| uuid.starts_with(hex8))
                .collect(),
        };
        let Some(purl) = maven_purl(&site.group, &site.artifact, base).filter(|_| {
            is_maven_coordinate(&site.group)
                && is_maven_coordinate(&site.artifact)
                && is_maven_version_text(&site.suffixed)
        }) else {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: {ga} <version>{}</version> is not a usable Maven coordinate",
                    site.suffixed
                ),
            );
            continue;
        };
        match candidates.as_slice() {
            [uuid] => ties.entry((*uuid).clone()).or_default().push((
                purl,
                site.group,
                site.artifact,
                site.suffixed,
                site.rels,
            )),
            // A vendored pin (its comment names a patch no hosted
            // repository serves), or one whose committed tree serves it:
            // attributed through the vendor ledger.
            [] if site.uuid.is_some()
                || ctx
                    .exists(&format!(
                        "{}/{}",
                        layout::MAVEN2_TREE,
                        layout::artifact_path(
                            &site.group,
                            &site.artifact,
                            &site.suffixed,
                            None,
                            "jar"
                        )
                    ))
                    .await => {}
            [] => out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                file,
                format!(
                    "{file}: {ga} <version>{}</version> carries a Socket patch suffix but no \
                     socket-patch-<uuid> repository's uuid starts with {hex8}",
                    site.suffixed
                ),
            ),
            several => out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                file,
                format!(
                    "{file}: {ga} <version>{}</version> matches several Socket patch \
                     repositories ({}); the 8-hex suffix cannot tell which one serves it",
                    site.suffixed,
                    several
                        .iter()
                        .map(|uuid| uuid.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
        }
    }

    let mut checksums: Option<BTreeMap<String, String>> = None;
    let mut selection: Option<MavenSelection> = None;
    for (uuid, (url, declared_in)) in &hosted {
        let file = declared_in.iter().next().map_or(POM, String::as_str);
        let Some(pins) = ties.get(uuid) else {
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                file,
                format!(
                    "{file}: repository socket-patch-{uuid} is tied to no dependency (no \
                     <version> of the reactor carries the -socket.{} suffix; a same-GAV \
                     repository cannot be attributed to an artifact)",
                    &uuid[..8]
                ),
            );
            continue;
        };
        let [(purl, group, artifact, pinned, wired_in)] = &pins[..] else {
            let purls: Vec<&str> = pins.iter().map(|(purl, ..)| purl.as_str()).collect();
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                file,
                format!(
                    "{file}: repository socket-patch-{uuid} is pinned by several packages \
                     ({}); a Socket patch repository serves exactly one artifact",
                    purls.join(", ")
                ),
            );
            continue;
        };
        if checksums.is_none() {
            // (The root pom is the one whose model declares the Maven.)
            let root_pom = texts.get(POM).map(String::as_str).unwrap_or_default();
            checksums = Some(trusted_checksums(ctx, config, root_pom, out).await);
        }
        let jar = layout::artifact_path(group, artifact, pinned, None, "jar");
        let integrity = checksums
            .as_ref()
            .and_then(|c| c.get(&jar))
            .map(|hex| LockIntegrity::Sha256Hex(hex.clone()));
        for rel in wired_in.iter().chain(declared_in).collect::<BTreeSet<_>>() {
            out.push(PatchedRef::hosted(
                purl.clone(),
                uuid.clone(),
                rel,
                Some(url),
                integrity.clone(),
                false,
            ));
        }
        // What each module selects, read once and only for a reactor that
        // carries a hosted pin.
        if selection.is_none() {
            selection = Some(match ctx.view.disk_root() {
                Some(root) => {
                    let root = root.to_path_buf();
                    tokio::task::spawn_blocking(move || MavenSelection::for_project(&root))
                        .await
                        .unwrap_or_else(|_| {
                            MavenSelection::unavailable("what Maven selects could not be read")
                        })
                }
                None => MavenSelection::unavailable(
                    "the project is not on disk, so what Maven selects in each module is \
                     not read",
                ),
            });
        }
        let base = split_socket_version(pinned).map_or("", |(base, _)| base);
        let coords = crate::vendor::jvm::Coords {
            group_id: group,
            artifact_id: artifact,
            version: base,
            uuid,
        };
        // A pom that could not be read may declare the base version
        // itself, whatever the others are wired to.
        let why = match unread.first() {
            Some(first) => Some(format!(
                "a pom of it cannot be read ({first}), so whether that module builds \
                 {group}:{artifact} unpatched is not known"
            )),
            None => reactor.unattestable(&coords, selection.as_ref().expect("read above")),
        };
        if let Some(why) = why {
            out.unattested(
                purl,
                uuid,
                wired_in.iter().next().map_or(file, String::as_str),
                format!(
                    "{POM} heads a multi-module reactor, and {why}; the build may resolve the \
                     upstream jar there (re-run `scan`, or patch the reactor with `scan --mode \
                     vendored`)"
                ),
                UnattestedKind::MavenReactorRoot,
            );
        }
    }
}

/// Whether the root pom itself declares `group:artifact`'s main jar among
/// the `<dependencies>` Maven always reads, with a version or without. Its
/// own declaration replaces any it would inherit, so a managed pin that
/// governs it is not a parent pom's to override.
fn declared_here(deps: &[PomDep], group: &str, artifact: &str) -> bool {
    deps.iter().any(|d| {
        !d.in_profile
            && !d.managed
            && !is_variant(d.type_text.as_deref(), d.classifier.as_deref())
            && d.group == group
            && d.artifact == artifact
    })
}

/// How many parent poms [`Ancestors::load`] follows.
const MAX_ANCESTORS: usize = 16;

/// What the poms the root inherits from say about one GA
/// ([`Ancestors::inherited`]).
enum Inherited {
    /// Nothing that overrides a managed pin: every parent pom was read and
    /// none declares the GA with a version, or the nearest one declaring it
    /// leaves the version to management (and replaces any above it).
    Clear,
    /// The parent pom `file` declares it with `version`.
    Declared { file: String, version: String },
    /// A parent pom could not be read, so neither can be ruled out.
    Unread,
}

/// The poms the root pom inherits from, nearest first, as far as the
/// checkout holds them. Maven merges a parent's `<dependencies>` into the
/// child and `<dependencyManagement>` fills in only a dependency that
/// declares no version, so a parent's own versioned declaration of a GA
/// defeats a pin the root carries in `<dependencyManagement>` alone
/// (verified on Maven 3.9.16: it lists the upstream jar and never asks for
/// the patched version; with the parent's declaration unversioned, or the
/// root declaring the GA itself, it asks for the patched one).
struct Ancestors {
    /// Each parent pom: its root-relative file, its `<dependencies>` with
    /// every profile's (any may be active), and its own alone.
    poms: Vec<(String, Vec<PomDecl>, Vec<PomDecl>)>,
    /// Whether the chain stops short of a pom with no `<parent>`: a parent
    /// Maven resolves from a repository (`<relativePath/>`, no pom at the
    /// relative path, or one that is another project), one outside the
    /// repository, one that does not parse, or too long a chain.
    unread: bool,
}

impl Ancestors {
    /// Follow `<parent>` from the root pom `raw` through the checkout. A
    /// quiet read: a parent pom is not a file hosted mode writes, and
    /// nothing in it is wiring.
    async fn load(ctx: &DiscoverCtx<'_>, raw: &str) -> Self {
        use crate::utils::relpath::{is_anchored, normalize_rel_keeping_escapes};
        let mut chain = Ancestors {
            poms: Vec::new(),
            unread: true,
        };
        let Ok(mut model) = pom_model(raw, false) else {
            return chain;
        };
        let mut file = POM.to_string();
        let mut seen = BTreeSet::from([file.clone()]);
        loop {
            let Some((group, artifact, version, relative)) = model.parent.clone() else {
                chain.unread = false;
                return chain;
            };
            let relative = relative.as_deref().map_or("../pom.xml", str::trim);
            if relative.is_empty() || is_anchored(relative) || chain.poms.len() >= MAX_ANCESTORS {
                return chain;
            }
            let path = match file.rsplit_once('/') {
                Some((dir, _)) => normalize_rel_keeping_escapes(&format!("{dir}/{relative}")),
                None => normalize_rel_keeping_escapes(relative),
            };
            // A `<relativePath>` may name the pom or its directory.
            let candidates = if path.is_empty() {
                vec![POM.to_string()]
            } else {
                vec![path.clone(), format!("{path}/{POM}")]
            };
            let mut found = None;
            for candidate in candidates {
                if let Ok(text) = ctx.view.read_text(&candidate).await {
                    found = Some((candidate, text));
                    break;
                }
            }
            let Some((parent_file, text)) = found else {
                return chain;
            };
            let (Ok(own), Ok(all)) = (pom_model(&text, false), pom_model(&text, true)) else {
                return chain;
            };
            // Maven takes the pom at the relative path only when it is the
            // parent the reference names; else it resolves the parent from
            // a repository.
            let inherits = |part: fn(&PomParent) -> &Option<String>| {
                own.parent.as_ref().and_then(|p| part(p).clone())
            };
            let is_named = [
                (&group, own.group.clone().or_else(|| inherits(|p| &p.0))),
                (&artifact, own.artifact.clone()),
                (&version, own.version.clone().or_else(|| inherits(|p| &p.2))),
            ]
            .into_iter()
            .all(|(wanted, has)| wanted.is_none() || *wanted == has);
            if !is_named || !seen.insert(parent_file.clone()) {
                return chain;
            }
            chain
                .poms
                .push((parent_file.clone(), all.deps, own.deps.clone()));
            file = parent_file;
            model = own;
        }
    }

    /// What the chain means for a pin of `group:artifact` the root carries
    /// in `<dependencyManagement>` alone.
    fn inherited(&self, group: &str, artifact: &str) -> Inherited {
        // A coordinate spelled through a property is interpolated in the
        // child's model, which this reading does not build: it may name
        // the GA.
        let may_be = |text: &str, name: &str| text == name || text.contains("${");
        // Another `<type>` is another artifact, managed apart.
        let main_jar = |d: &PomDecl| {
            d.kind
                .as_deref()
                .is_none_or(|k| k == "jar" || k.contains("${"))
        };
        for (file, all, own) in &self.poms {
            let versioned = all.iter().find(|d| {
                d.version.is_some()
                    && main_jar(d)
                    && may_be(&d.group, group)
                    && may_be(&d.artifact, artifact)
            });
            if let Some(decl) = versioned {
                return Inherited::Declared {
                    file: file.clone(),
                    version: decl.version.clone().unwrap_or_default(),
                };
            }
            if own
                .iter()
                .any(|d| main_jar(d) && d.group == group && d.artifact == artifact)
            {
                return Inherited::Clear;
            }
        }
        if self.unread {
            Inherited::Unread
        } else {
            Inherited::Clear
        }
    }
}

/// `path -> sha256 hex` from `.mvn/checksums/checksums.sha256`, or empty
/// unless the pin is known to be enforced
/// ([`crate::formats::maven::trusted_checksums::Enforcement::Enforced`]):
/// `config` (`.mvn/maven.config`'s text, read once by [`extract`]) holds
/// every setting Maven reads the file by, and the Maven the project
/// declares (its Maven Wrapper, the model of its root pom `pom`) reads
/// the directory as the config spells it. A pin that only Maven 3 enforces,
/// in a project that does not say which Maven builds it, is not known to
/// be enforced, so it is not recorded as the content the lock pins.
/// Judged by the hosted rewriter's own rule, and only a line Maven checks
/// attests (`formats::maven::trusted_checksums`).
async fn trusted_checksums(
    ctx: &DiscoverCtx<'_>,
    config: Option<&str>,
    pom: &str,
    out: &mut Discovery,
) -> BTreeMap<String, String> {
    use crate::formats::maven::declared_maven::DeclaredMaven;
    use crate::formats::maven::trusted_checksums::{enforcement, pinned, Enforcement, Settings};
    let Some(config) = config else {
        return BTreeMap::new();
    };
    let settings = Settings::read(config);
    // The cheap test first: a config that enforces nothing needs no
    // wrapper read.
    if !settings.enforce() {
        return BTreeMap::new();
    }
    let wrapper = ctx.read_text(MVN_WRAPPER_PROPERTIES, out).await;
    let declared = DeclaredMaven::of(wrapper.as_deref(), Some(pom));
    if enforcement(&settings, &declared) != Enforcement::Enforced {
        return BTreeMap::new();
    }
    ctx.read_text(MVN_CHECKSUMS, out)
        .await
        .map(|text| pinned(&text))
        .unwrap_or_default()
}

// ── vendored ─────────────────────────────────────────────────────────────

async fn extract_vendored(
    ctx: &DiscoverCtx<'_>,
    deps: &[PomDep],
    vendored: &BTreeSet<String>,
    out: &mut Discovery,
) {
    // The vendored repository is a tree of jars: only a disk has one.
    let Some(root) = ctx.disk_root() else {
        return;
    };
    let swept: BTreeMap<String, Vec<String>> = sweep_vendor_dirs(root)
        .await
        .into_iter()
        .filter(|d| d.eco == "maven")
        .map(|d| (d.uuid, d.purls))
        .collect();
    for uuid in vendored {
        let dir = format!("{VENDOR_DIR}/maven/{uuid}");
        let purls = swept.get(uuid).map(Vec::as_slice).unwrap_or_default();
        let [purl] = purls else {
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                POM,
                format!(
                    "{POM}: repository socket-patch-vendor-{uuid} serves {dir}, which holds {} \
                     vendored {} — exactly one is needed to name the patched artifact",
                    purls.len(),
                    if purls.len() == 1 { "jar" } else { "jars" },
                ),
            );
            continue;
        };
        let Some((group, artifact, version)) = crate::utils::purl::parse_maven_purl(purl) else {
            continue;
        };
        let (group, artifact, version) = (group.as_ref(), artifact.as_ref(), version.as_ref());
        let rel = format!(
            "{dir}/{}",
            layout::artifact_path(group, artifact, version, None, "jar")
        );
        let jar_ok = tokio::fs::symlink_metadata(root.join(&rel))
            .await
            .is_ok_and(|m| m.is_file());
        let (Some(vref), Some(purl), true) = (
            vendor_ref(&rel),
            maven_purl(group, artifact, version),
            jar_ok
                && is_maven_coordinate(group)
                && is_maven_coordinate(artifact)
                && is_maven_version_text(version),
        ) else {
            out.diag(
                DIAG_REF_INVALID,
                POM,
                format!(
                    "{POM}: repository socket-patch-vendor-{uuid}: {rel} is not a usable \
                     maven2-layout jar for {purl}"
                ),
            );
            continue;
        };
        // `checksumPolicy=fail` makes the jar's `.sha1` sidecar part of the
        // wiring: a stale or missing one fails the file:// download and
        // Maven silently resolves the NEXT repository (Central's pristine
        // jar) — the committed members still hash-verify, but the build no
        // longer consumes them.
        if !jar_sidecar_matches(ctx, &rel, out).await {
            out.diag(
                DIAG_REF_INVALID,
                POM,
                format!(
                    "{POM}: repository socket-patch-vendor-{uuid}: {rel}.sha1 is missing or \
                     does not match the jar, so Maven (checksumPolicy=fail) rejects the \
                     vendored copy and resolves {purl} from the next repository"
                ),
            );
            continue;
        }
        // The vendored repository serves the ORIGINAL GAV; a pom that now
        // pins this GA to another version no longer consumes the artifact.
        {
            let versions = ga_versions(deps, group, artifact, pom_version);
            let effective = versions.effective();
            let conflicting = !effective.is_empty()
                && !effective.contains(version)
                && effective.iter().all(|v| !v.contains("${"));
            if conflicting {
                out.diag(
                    DIAG_REF_INVALID,
                    POM,
                    format!(
                        "{POM}: {group}:{artifact} resolves {effective:?}, not the vendored \
                         {version} that repository socket-patch-vendor-{uuid} serves"
                    ),
                );
                continue;
            }
        }
        for (kind, detail) in bypasses(deps, group, artifact, version, Wiring::Vendored) {
            out.unattested(&purl, uuid, POM, detail, kind);
        }
        out.push(PatchedRef::vendored(purl, &vref, POM, None));
    }
}

/// Whether `<jar_rel>.sha1` exists and names the jar's sha1, read the way
/// maven-resolver reads a checksum file ([`sha1_sidecar_matches`]). Both
/// reads go through the guarded ctx helpers; unreadable = no match.
async fn jar_sidecar_matches(ctx: &DiscoverCtx<'_>, jar_rel: &str, out: &mut Discovery) -> bool {
    let Some(bytes) = ctx.read_bytes(jar_rel, out).await else {
        return false;
    };
    let Some(recorded) = ctx.read_text(&format!("{jar_rel}.sha1"), out).await else {
        return false;
    };
    sha1_sidecar_matches(&bytes, &recorded)
}

// ── repository classification ────────────────────────────────────────────

enum RepoKind {
    Hosted { uuid: String, url: String },
    Vendored { uuid: String },
    NotOurs,
}

/// Which Socket wiring (if any) `repo` is; a Socket-shaped repository that
/// fails validation is diagnosed and treated as [`RepoKind::NotOurs`].
fn classify_repo(ctx: &DiscoverCtx<'_>, repo: &PomRepo, out: &mut Discovery) -> RepoKind {
    let id = repo.id.as_str();
    let url = repo.url.as_str();
    let id_socket = id.starts_with(crate::patch::redirect::generation::PIN_NAME_PREFIX);
    let id_hosted = socket_patch_name_uuid(id, false);
    let id_vendored = socket_patch_name_uuid(id, true);
    let url_hosted = ctx.hosted_uuid(url);
    let url_vendor_text = names_vendor_dir(url);
    if !id_socket && url_hosted.is_none() && !url_vendor_text {
        return RepoKind::NotOurs;
    }
    // The JVM backend's one shared fallback repository names no patch; its
    // ledger entries prove their own liveness.
    if id == crate::vendor::jvm::maven_reactor::REPO_ID
        && url == crate::vendor::jvm::maven_reactor::REPO_URL
    {
        return RepoKind::NotOurs;
    }
    let invalid = |out: &mut Discovery, why: &str| {
        out.diag(
            DIAG_REF_INVALID,
            POM,
            format!("{POM}: <repository> id {id:?} url {url:?}: {why}"),
        );
        RepoKind::NotOurs
    };
    if repo.in_profile {
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            POM,
            format!(
                "{POM}: Socket <repository> {id:?} is inside <profiles>, which Maven reads only \
                 when that profile is active"
            ),
        );
        return RepoKind::NotOurs;
    }
    if let Some(expected) = id_vendored {
        let url_uuid = BASEDIR_PREFIXES
            .iter()
            .find_map(|p| url.strip_prefix(p))
            .and_then(vendor_uuid_dir)
            .filter(|(eco, _)| eco == "maven")
            .map(|(_, uuid)| uuid);
        return match url_uuid {
            Some(uuid) if uuid == expected => RepoKind::Vendored { uuid },
            Some(_) => {
                // The url is this project's vendor tree: the id is a Socket
                // identity too, rejected (discover rule 11).
                ctx.recognize_paired_name(POM, &expected, WiringMode::Vendored);
                invalid(out, "the url's .socket/vendor/maven/<uuid> is not the id's uuid")
            }
            None => invalid(
                out,
                "a vendored repository url must be file://${project.basedir}/.socket/vendor/maven/<uuid>",
            ),
        };
    }
    if let Some(expected) = id_hosted {
        return match url_hosted {
            Some(uuid) if uuid == expected => RepoKind::Hosted {
                uuid,
                url: url.to_string(),
            },
            Some(_) => {
                // The url is on the Socket host: the id's uuid is a Socket
                // identity too, and this pairing is rejected (rule 11) —
                // else the pom's `<id>` text would revive a ledger for it.
                ctx.recognize_paired_name(POM, &expected, WiringMode::Hosted);
                invalid(
                    out,
                    "the url's patch uuid is not the id's uuid (a placeholder or edited url)",
                )
            }
            None => invalid(out, "the url is not on the Socket patch server"),
        };
    }
    invalid(
        out,
        "a Socket repository needs the id socket-patch-<uuid> (hosted) or \
         socket-patch-vendor-<uuid> (vendored) with a matching url",
    )
}

// ── dependency versions ──────────────────────────────────────────────

/// Distinct versions of one `groupId:artifactId`'s main jar among the
/// declarations Maven always reads (profiles excluded), split by where
/// they are declared.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct GaVersions {
    direct: BTreeSet<String>,
    managed: BTreeSet<String>,
}

impl GaVersions {
    /// Maven's own precedence: a direct literal version wins over the
    /// managed one; the managed version applies only when no direct
    /// declaration carries a version.
    fn effective(&self) -> &BTreeSet<String> {
        if self.direct.is_empty() {
            &self.managed
        } else {
            &self.direct
        }
    }
}

/// Which version of a declaration to read: as the pom spells it
/// ([`pom_version`], what the hosted rewriter writes and rolls back) or as
/// the build resolves it ([`build_version`]).
type VersionOf = fn(&PomDep) -> Option<&str>;

fn pom_version(d: &PomDep) -> Option<&str> {
    d.version.as_deref()
}

fn build_version(d: &PomDep) -> Option<&str> {
    d.build_version.as_deref()
}

/// Every version the build may resolve for `d` (`None` when it has no
/// `<version>`): [`build_version`], then each version a combination of
/// active profiles' `<properties>` moves it to
/// ([`PomDep::version_alternatives`]).
fn resolutions(d: &PomDep) -> impl Iterator<Item = Option<&str>> {
    std::iter::once(build_version(d)).chain(
        d.version_alternatives
            .iter()
            .map(|a| Some(a.value.as_str())),
    )
}

/// Only a suffixed main-jar declaration outside profiles can supply a
/// hosted pin. Resolving all versions for every GA would scan the entire
/// POM once per dependency, including when there are no pins.
fn hosted_pin_candidates(deps: &[PomDep]) -> BTreeSet<(&str, &str)> {
    let live = deps
        .iter()
        .filter(|d| !d.in_profile && !is_variant(d.type_text.as_deref(), d.classifier.as_deref()))
        .filter_map(|d| Some(((d.group.as_str(), d.artifact.as_str()), pom_version(d)?)));
    let mut pins = BTreeSet::new();
    for ((group, artifact), version) in live.clone() {
        if split_socket_version(version).is_none() {
            continue;
        }
        // An unresolved property can supply the version for a different
        // GA through may_shadow. In that case consider every live GA.
        if group.contains("${") || artifact.contains("${") {
            return live.map(|(ga, _)| ga).collect();
        }
        pins.insert((group, artifact));
    }
    pins
}

/// The declarations `in_scope` keeps that may be `group:artifact`'s main
/// jar: its own, plus every one whose groupId or artifactId is a property
/// this pom does not define and may be this GA (#683,
/// [`may_shadow`](crate::formats::maven::may_shadow)) — its version then
/// takes part in Maven's precedence, unseen under the literal key. A
/// variant ([`is_variant`]: a classifier such as `sources`, `tests` or a
/// native build, or a type such as `test-jar`) is its own artifact,
/// managed apart from the main jar: it neither pins nor shadows it
/// ([`classifier_declarations`]).
fn main_jar_declarations<'a>(
    deps: &'a [PomDep],
    group: &'a str,
    artifact: &'a str,
    in_scope: impl Fn(&PomDep) -> bool + 'a,
) -> impl Iterator<Item = &'a PomDep> + 'a {
    deps.iter().filter(move |d| {
        in_scope(d)
            && !is_variant(d.type_text.as_deref(), d.classifier.as_deref())
            && ((d.group == group && d.artifact == artifact)
                || may_shadow(
                    (&d.group, &d.artifact),
                    d.type_text.as_deref(),
                    None,
                    (group, artifact),
                ))
    })
}

/// The executable variants of `group:artifact` ([`is_variant`] and
/// [`is_executable_variant`]: tests, `test-jar`, a native or JDK-specific
/// build; not `sources` / `javadoc`) that `in_scope` keeps, with the label
/// they are reported by ([`variant_label`]). A groupId or artifactId that
/// is a property this pom does not define may be this GA ([`may_name`]),
/// so it counts too.
fn classifier_declarations<'a>(
    deps: &'a [PomDep],
    group: &'a str,
    artifact: &'a str,
    in_scope: impl Fn(&PomDep) -> bool + 'a,
) -> impl Iterator<Item = (&'a PomDep, &'a str)> + 'a {
    deps.iter()
        .filter(move |d| {
            in_scope(d) && may_name(&d.group, group) && may_name(&d.artifact, artifact)
        })
        .filter_map(|d| {
            let (t, c) = (d.type_text.as_deref(), d.classifier.as_deref());
            (is_variant(t, c) && is_executable_variant(t, c)).then(|| (d, variant_label(t, c)))
        })
}

/// What Maven may resolve for `group:artifact`'s main jar from the
/// declarations it always reads ([`main_jar_declarations`] outside
/// `<profiles>`), each read through `version_of`.
fn ga_versions(deps: &[PomDep], group: &str, artifact: &str, version_of: VersionOf) -> GaVersions {
    let mut versions = GaVersions::default();
    for dep in main_jar_declarations(deps, group, artifact, |d| !d.in_profile) {
        let Some(version) = version_of(dep) else {
            continue;
        };
        if dep.managed {
            versions.managed.insert(version.to_string());
        } else {
            versions.direct.insert(version.to_string());
        }
    }
    versions
}

/// Which wiring serves a GA's pin, for [`bypasses`].
#[derive(Debug, Clone, Copy)]
enum Wiring {
    /// The hosted `<base>-socket.<hex8>` pin: the grant serves the main
    /// jar; a classifier copy AT the pin exists nowhere, so the build fails
    /// closed rather than run unpatched code.
    Hosted,
    /// The pre-v5 single-pom vendored repository: the original GAV's main
    /// jar only, so every classifier copy comes from the next repository.
    Vendored,
}

/// Every way the build may bypass the wired `group:artifact` pin `pinned`
/// (the hosted suffixed version, or the vendored repository's original
/// one), with the [`UnattestedKind`] it is reported as: the ref stays (so
/// rollback, remove and list still find the wiring) but is not attested.
fn bypasses(
    deps: &[PomDep],
    group: &str,
    artifact: &str,
    pinned: &str,
    wiring: Wiring,
) -> Vec<(UnattestedKind, String)> {
    let ga = format!("{group}:{artifact}");
    let mut found = Vec::new();
    // `.mvn/maven.config`'s `-D` user properties, which Maven reads before
    // the pom's `<properties>`, redefine what the pin is spelled through.
    // Only a property that moves the build OFF the pin is an override: one
    // `.mvn/maven.config` alone defines, at the pinned version, is the pin.
    let spelled = ga_versions(deps, group, artifact, pom_version);
    let built = ga_versions(deps, group, artifact, build_version);
    let resolved = built.effective();
    if resolved != spelled.effective() && !(resolved.len() == 1 && resolved.contains(pinned)) {
        let listed = if resolved.is_empty() {
            "no version this pom gives".to_string()
        } else {
            resolved
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        found.push((
            UnattestedKind::MavenConfigOverride,
            format!(
                "{POM}: {ga} is wired to {pinned}, but a -D user property in {MVN_CONFIG} \
                 (which Maven reads before the pom's <properties>) makes it resolve {listed}"
            ),
        ));
    }
    // Each declaration as written, then as each combination of profiles
    // that moves its coordinates reads it: what it then declares is weighed
    // by the same checks.
    let moved: Vec<PomDep> = retargeted(deps).collect();
    let read: std::borrow::Cow<[PomDep]> = if moved.is_empty() {
        std::borrow::Cow::Borrowed(deps)
    } else {
        std::borrow::Cow::Owned(deps.iter().cloned().chain(moved).collect())
    };
    if let Some(detail) = unpatched_classifier_copy(&read, group, artifact, pinned, wiring) {
        found.push((UnattestedKind::MavenClassifierUnpatched, detail));
    }
    let pin_managed = built.direct.is_empty();
    if let Some(detail) = profile_override(&read, group, artifact, pinned, pin_managed)
        .or_else(|| pin_retargeted(deps, group, artifact, pinned, pin_managed))
    {
        found.push((UnattestedKind::MavenProfileUnpatched, detail));
    }
    found
}

/// Each declaration's [`PomDep::coordinate_alternatives`] as a declaration
/// of its own: what Maven reads while those profiles are active, so read
/// only then (`in_profile`), at the version it resolves there, and marked
/// with the profiles that give it ([`PomDep::retargeted_by`]). Its `<type>`
/// is read as Maven maps it ([`classpath_copy`]): one that is no jar on
/// the classpath gives no reading.
fn retargeted(deps: &[PomDep]) -> impl Iterator<Item = PomDep> + '_ {
    deps.iter().flat_map(|d| {
        d.coordinate_alternatives.iter().filter_map(move |r| {
            let classifier = classpath_copy(d.type_text.as_deref(), d.classifier.as_deref())?
                .map(str::to_string);
            let type_text = d
                .type_text
                .clone()
                .filter(|t| t == "jar" || t.contains("${"));
            Some(PomDep {
                group: r.group.clone(),
                artifact: r.artifact.clone(),
                coordinate_alternatives: Vec::new(),
                version: r.version.clone(),
                build_version: r.version.clone(),
                version_alternatives: Vec::new(),
                classifier,
                type_text,
                in_profile: true,
                retargeted_by: Some(r.by.clone()),
                ..d.clone()
            })
        })
    })
}

/// How a declaration [`retargeted`] reads, for a detail: the declaration as
/// written and the profiles that make it `group:artifact` (or a property
/// it leaves unresolved that may be).
fn retargeted_text(d: &PomDep, by: &MovedBy, group: &str, artifact: &str) -> String {
    format!(
        "declared {}:{}, whose coordinates the <properties> of {by} make {}",
        d.group_text,
        d.artifact_text,
        named(d, group, artifact)
    )
}

/// `d`'s GA for a detail, with `group:artifact` when it only may be that
/// (through a property this pom leaves unresolved).
fn named(d: &PomDep, group: &str, artifact: &str) -> String {
    if d.group == group && d.artifact == artifact {
        format!("{group}:{artifact}")
    } else {
        format!(
            "{}:{} (which may be {group}:{artifact})",
            d.group, d.artifact
        )
    }
}

/// Why the live main-jar declaration carrying `group:artifact`'s pin
/// `pinned` (a managed one only where management governs it,
/// `pin_managed`) stops naming it whenever some combination of profiles is
/// active whose `<properties>` redefine a property its coordinates name
/// ([`PomDep::coordinate_alternatives`]): the pin then no longer applies to
/// `group:artifact`, which resolves from its other declarations or a
/// transitive path. (A declaration that becomes `group:artifact` there is
/// weighed through [`retargeted`].)
fn pin_retargeted(
    deps: &[PomDep],
    group: &str,
    artifact: &str,
    pinned: &str,
    pin_managed: bool,
) -> Option<String> {
    deps.iter()
        .filter(|d| {
            !d.in_profile
                && d.classifier.is_none()
                && (!d.managed || pin_managed)
                && d.group == group
                && d.artifact == artifact
                && build_version(d) == Some(pinned)
        })
        .find_map(|d| {
            let moved = d.coordinate_alternatives.first()?;
            Some(format!(
                "{POM}: the declaration {}:{} carrying the patched {pinned} names \
                 {group}:{artifact}, but the <properties> of {} redefine its coordinates to \
                 {}:{}; whenever that applies the pin no longer applies to {group}:{artifact}, \
                 which Maven resolves from its other declarations instead",
                d.group_text, d.artifact_text, moved.by, moved.group, moved.artifact
            ))
        })
}

/// Why the first executable variant of `group:artifact`
/// ([`classifier_declarations`]) — live or inside `<profiles>` — runs code
/// the wiring does not serve, if one does. A variant is its own
/// coordinate: the main-jar pin does not retarget it. Its version is its
/// own `<version>`, else a `<dependencyManagement>` entry with the same
/// classifier and type (Maven keys management by both); a profile's entry
/// overrides the live one while that profile is active, and with no live
/// entry the version comes from outside this pom (fail closed). A hosted
/// copy is fine only at the pin itself ([`Wiring::Hosted`]); a vendored one
/// never is.
fn unpatched_classifier_copy(
    deps: &[PomDep],
    group: &str,
    artifact: &str,
    pinned: &str,
    wiring: Wiring,
) -> Option<String> {
    let served = match wiring {
        Wiring::Hosted => Some(pinned),
        Wiring::Vendored => None,
    };
    // Each version a declaration may resolve, flagged when a profile gives
    // it: the declaration's own profile, or one whose `<properties>` move
    // it (every resolution after the first).
    fn flagged(d: &PomDep, in_profile: bool) -> Vec<(Option<&str>, bool)> {
        resolutions(d)
            .enumerate()
            .map(|(i, v)| (v, in_profile || i > 0))
            .collect()
    }
    // Each entry also carries whether it names `group:artifact` literally:
    // one reached only through an undefined property ([`may_name`]) may
    // manage another GA, so it never stands in for this copy's version alone.
    fn key(d: &PomDep) -> (Option<&str>, Option<&str>) {
        management_key(d.type_text.as_deref(), d.classifier.as_deref())
    }
    let managed = |copy: &PomDep, in_profile: bool| -> Vec<(Option<&str>, bool, bool)> {
        classifier_declarations(deps, group, artifact, move |d| {
            d.managed && d.in_profile == in_profile
        })
        .filter(|(m, _)| key(m) == key(copy))
        .flat_map(|(d, _)| {
            let literal = d.group == group && d.artifact == artifact;
            flagged(d, in_profile)
                .into_iter()
                .map(move |(v, p)| (v, p, literal))
        })
        .collect()
    };
    classifier_declarations(deps, group, artifact, |d| !d.managed).find_map(|(d, classifier)| {
        let resolved: Vec<(Option<&str>, bool)> = match build_version(d) {
            Some(_) => flagged(d, false),
            None => {
                let mut live = managed(d, false);
                // Without a live entry that surely manages this GA, the
                // version may come from outside this pom: fail closed.
                if !live.iter().any(|(_, _, literal)| *literal) {
                    live.push((None, false, true));
                }
                // A profile entry with no `<version>` (scope or exclusions
                // only) overrides no version.
                live.extend(managed(d, true).into_iter().filter(|(v, _, _)| v.is_some()));
                live.into_iter().map(|(v, p, _)| (v, p)).collect()
            }
        };
        let (version, from_profile) = resolved
            .into_iter()
            .find(|(version, _)| version.is_none() || *version != served)?;
        Some(format!(
            "{POM}: {group}:{artifact}:{classifier}{} resolves <version>{}</version>, {}",
            match &d.retargeted_by {
                Some(by) => format!(" ({})", retargeted_text(d, by, group, artifact)),
                None if d.in_profile || from_profile => " (inside <profiles>)".to_string(),
                None => String::new(),
            },
            version.unwrap_or("(none in this pom)"),
            match wiring {
                Wiring::Hosted => format!(
                    "not the patched {pinned}; the Socket patch covers only the main jar, so \
                     that classifier copy keeps the unpatched code on the classpath"
                ),
                Wiring::Vendored => "which the vendored repository does not serve (it holds \
                                     only the main jar), so Maven fetches the public \
                                     classifier jar"
                    .to_string(),
            }
        ))
    })
}

/// Why a `<profiles>` declaration of `group:artifact`'s main jar
/// ([`main_jar_declarations`]) moves it off `pinned` whenever that profile
/// is active, for the first such one: a version other than the pin. A
/// profile's `<dependencies>` merge over the pom's own, so a direct one
/// always overrides the pin; its `<dependencyManagement>` overrides only
/// what management governs, which `pin_managed` (no live direct version)
/// says. Activation is not evaluated, so every profile counts, as in
/// vendored mode. A declaration without a version takes the live one and
/// moves nothing, and a `pom` typed one carries no code (a `java-source` /
/// `javadoc` typed one is a non-executable variant, never a main jar).
/// Every version a profile's `<properties>` may give the declaration
/// counts too ([`PomDep::version_alternatives`]).
///
/// The same holds for a live declaration that resolves `pinned` through a
/// property some profile's `<properties>` redefine (or one it names, or
/// several profiles together) to another version: Maven merges an active
/// profile's properties over the pom's own before it interpolates.
/// Vendored mode refuses to pin over such a property (`version_override`).
fn profile_override(
    deps: &[PomDep],
    group: &str,
    artifact: &str,
    pinned: &str,
    pin_managed: bool,
) -> Option<String> {
    main_jar_declarations(deps, group, artifact, |_| true)
        .filter(|d| is_main_jar(d.type_text.as_deref(), d.classifier.as_deref()))
        .filter(|d| !d.managed || pin_managed)
        .find_map(|d| {
            let section = if d.managed {
                "<dependencyManagement> "
            } else {
                ""
            };
            let named = named(d, group, artifact);
            if !d.in_profile {
                // Off the pin as built, it is no pin (or another bypass).
                // One this pom leaves unresolved (a parent pom's property)
                // may be the pin.
                let built = build_version(d)?;
                let unresolved = built.contains("${");
                if built != pinned && !unresolved {
                    return None;
                }
                // The smallest combination of profiles that moves it: for
                // an unresolved one, to a version this pom does give.
                let moved = d
                    .version_alternatives
                    .iter()
                    .find(|a| a.value != pinned && !(unresolved && a.value.contains("${")))?;
                let declared = d.version_text.as_deref().unwrap_or_default();
                let value = if !matches!(moved.by, MovedBy::Profiles(_)) {
                    "resolve a version this reader cannot work out".to_string()
                } else if moved.value.contains("${") {
                    format!("nothing it can resolve ({})", moved.value)
                } else {
                    moved.value.clone()
                };
                return Some(format!(
                    "{POM}: {section}{named} <version>{declared}</version> {} the \
                     patched {pinned}, but the <properties> of {} make it {value}; whenever that \
                     applies Maven resolves it instead of the pin",
                    if unresolved {
                        "may resolve"
                    } else {
                        "resolves"
                    },
                    moved.by
                ));
            }
            let version = resolutions(d).find_map(|v| v.filter(|v| *v != pinned))?;
            if let Some(by) = &d.retargeted_by {
                return Some(format!(
                    "{POM}: a {section}declaration {} carries <version>{version}</version>, \
                     not the patched {pinned}; whenever that applies Maven resolves it instead \
                     of the pin",
                    retargeted_text(d, by, group, artifact)
                ));
            }
            Some(format!(
                "{POM}: a <profiles> {section}declaration of {named} carries \
                 <version>{version}</version>, not the patched {pinned}; whenever that profile \
                 is active Maven resolves it instead of the pin"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::super::*;
    use crate::vendor::lock_inventory::LockIntegrity;

    async fn run(p: &Project) -> Discovery {
        p.run(|c, o| Box::pin(super::extract(c, o))).await
    }

    /// The uuid every committed maven redirect fixture uses.
    const FX_UUID: &str = "77777777-7777-7777-7777-777777777777";
    const FX_PURL: &str = "pkg:maven/org.slf4j/slf4j-api@1.7.36";
    const FX_JAR_SHA: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn fixture(case: &str) -> Project {
        let p = Project::new();
        p.copy_fixture(&format!("redirect/maven/pom/{case}/expected"));
        p
    }

    fn hosted_repo(id: &str, url: &str) -> String {
        format!(
            "    <repository>\n      <id>{id}</id>\n      <url>{url}</url>\n      \
             <releases>\n        <enabled>true</enabled>\n        \
             <checksumPolicy>fail</checksumPolicy>\n      </releases>\n    </repository>\n"
        )
    }

    fn registry_url(uuid: &str) -> String {
        format!("https://patch.socket.dev/patch-registry/maven/{TOKEN}/{uuid}/maven2")
    }

    /// The hosted repository for `UUID_A` on the Socket registry.
    fn hosted_repo_a() -> String {
        hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A))
    }

    /// A `<dependency>` with `tail` (a `<classifier>`, `<type>`, ...) after
    /// its optional `<version>`.
    fn decl(g: &str, a: &str, v: Option<&str>, tail: &str) -> String {
        let v = v.map_or(String::new(), |v| format!("<version>{v}</version>"));
        format!("<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>{v}{tail}</dependency>\n")
    }

    fn dep(g: &str, a: &str, v: Option<&str>) -> String {
        decl(g, a, v, "")
    }

    /// A slf4j-api `<classifier>{c}</classifier>` copy.
    fn classified(c: &str, v: Option<&str>) -> String {
        decl(
            "org.slf4j",
            "slf4j-api",
            v,
            &format!("<classifier>{c}</classifier>"),
        )
    }

    /// A slf4j-api `<type>{t}</type>` declaration.
    fn typed(t: &str, v: Option<&str>) -> String {
        decl("org.slf4j", "slf4j-api", v, &format!("<type>{t}</type>"))
    }

    fn pom(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  \
             <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  \
             <artifactId>app</artifactId>\n  <version>1.0.0</version>\n{body}</project>\n"
        )
    }

    fn suffixed(uuid: &str) -> String {
        format!("1.7.36-socket.{}", &uuid[..8])
    }

    /// A hosted project pinning slf4j-api to `uuid`'s suffixed version.
    fn hosted_pom(uuid: &str) -> String {
        pom(&format!(
            "<dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
            dep("org.slf4j", "slf4j-api", Some(&suffixed(uuid))),
            hosted_repo(&format!("socket-patch-{uuid}"), &registry_url(uuid)),
        ))
    }

    // ── hosted: committed rewriter fixtures ─────────────────────────────

    #[tokio::test]
    async fn every_fail_closed_rewriter_fixture_yields_the_patch_uuid_not_the_token() {
        // direct literal rewrite, trusted-checksums merge into an existing
        // maven.config, an added <dependencyManagement> for a transitive, an
        // existing depMgmt + unversioned direct dep, an existing
        // <repositories> block.
        for case in [
            "basic",
            "mvn-config-merge",
            "transitive-depmgmt",
            "existing-depmgmt",
            "existing-repositories",
            // The scope-aware rewrites (#259, #262, #342): what the rewriter
            // reports redirected, VEX attests — a commented-out, profile or
            // plugin declaration and a classifier sibling left at the base
            // version neither pin nor shadow the main jar.
            "comment-dependency",
            "profile-repositories",
            "plugin-dependency",
            "profile-depmgmt",
            "commented-repositories",
            "classifier-sources-sibling",
            "classifier-only-transitive-main",
            "self-closed-repositories",
            "depmgmt-comment",
            "self-closed-depmgmt",
            // A project that declares Maven 4 (a 4.1.0 model), wired with
            // the spelling Maven 4 reads.
            "maven4-model",
        ] {
            let out = run(&fixture(case)).await;
            assert_refs(&out, &[(FX_PURL, FX_UUID, WiringMode::Hosted)]);
            assert!(out.diagnostics.is_empty(), "{case}: {:?}", out.diagnostics);
            let r = &out.refs[0];
            assert_eq!(r.source_file, std::path::PathBuf::from("pom.xml"), "{case}");
            // The checksum is the content the lock pins only where the pin
            // is known to be enforced. The fixtures that declare no Maven
            // carry the default spelling, which Maven 3 enforces and Maven
            // 4 does not: nothing says which builds them, so nothing is
            // recorded. (mvn-config-merge besides keeps the user's
            // `originAware=true`, under which Maven reads a per-repository
            // summary file, not this one.) Only the project that declares
            // Maven 4 and has the spelling Maven 4 reads is known to
            // enforce its pin.
            let integrity =
                (case == "maven4-model").then(|| LockIntegrity::Sha256Hex(FX_JAR_SHA.into()));
            assert_eq!(r.locked_integrity, integrity, "{case}");
            assert!(!r.integrity_required, "{case}");
            assert!(r.lockfile_basis_ok(), "{case}");
            assert!(
                r.url.as_deref().is_some_and(|u| u.ends_with("/maven2")),
                "{case}: {:?}",
                r.url
            );
        }
    }

    #[tokio::test]
    async fn rerun_fixture_input_is_already_wired() {
        let p = Project::new();
        p.copy_fixture("redirect/maven/pom/rerun-noop/input");
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, FX_UUID, WiringMode::Hosted)]);
        // Wired, and attested from the pin alone: the checksum counts as
        // the content the lock pins once the project names a Maven that
        // enforces the spelling it carries.
        assert!(out.refs[0].lockfile_basis_ok());
        assert_eq!(out.refs[0].locked_integrity, None);
        p.write(
            ".mvn/wrapper/maven-wrapper.properties",
            "distributionUrl=https://repo/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n"
                .to_string(),
        );
        let out = run(&p).await;
        assert!(out.refs[0].locked_integrity.is_some());
    }

    #[tokio::test]
    async fn same_gav_fallback_is_unattributable() {
        let out = run(&fixture("no-suffix-fallback")).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
        assert!(out.diagnostics[0].detail.contains("pom.xml"));
        // The repository names the patch on the Socket host, so it is
        // recognized: a ledger claim for it is dead (rule 11).
        assert_eq!(out.hosted_claim(FX_PURL, FX_UUID), Some(false));
    }

    // ── a managed pin under a parent pom ────────────────────────────────

    /// A `<parent>` reference to `com.corp:corp-parent:3` with `relative`
    /// as its `<relativePath>` element (`""`: none, Maven's `../pom.xml`).
    fn parent_ref(relative: &str) -> String {
        format!(
            "<parent><groupId>com.corp</groupId><artifactId>corp-parent</artifactId>\
             <version>3</version>{relative}</parent>\n"
        )
    }

    /// The project at `app/` of a checkout: a root pom under `parent`
    /// whose only slf4j-api pin is patch A's `<dependencyManagement>` entry
    /// (what hosted scan writes for a GA the pom has no literal version
    /// of), with `direct` as its own `<dependencies>`.
    fn managed_pin_under(parent: &str, direct: &str) -> Project {
        let p = Project::nested("app");
        p.write(
            "pom.xml",
            pom(&format!(
                "{parent}<dependencyManagement><dependencies>\n{}</dependencies>\
                 </dependencyManagement>\n<dependencies>\n{direct}</dependencies>\n\
                 <repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                hosted_repo_a(),
            )),
        );
        p
    }

    /// The pom of `com.corp:<artifact>:3` holding `body`.
    fn corp_pom(artifact: &str, body: &str) -> String {
        format!(
            "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.corp</groupId>\n  \
             <artifactId>{artifact}</artifactId>\n  <version>3</version>\n  \
             <packaging>pom</packaging>\n{body}</project>\n"
        )
    }

    fn dependencies(decls: &str) -> String {
        format!("<dependencies>\n{decls}</dependencies>\n")
    }

    const SLF4J: &str = "pkg:maven/org.slf4j/slf4j-api@1.7.36";

    /// A managed pin governs a dependency only where the declaration Maven
    /// builds carries no version of its own. A pom inherits its parents'
    /// `<dependencies>`, so one that declares the GA with a version (in the
    /// parent, its parent, or a profile of either) is what the build
    /// resolves: real Maven 3.9.16 lists the upstream jar and never asks
    /// for the patched version. The ref stays, unattested.
    #[tokio::test]
    async fn a_managed_pin_a_parent_pom_overrides_is_not_attested() {
        let literal = dependencies(&dep("org.slf4j", "slf4j-api", Some("1.7.36")));
        type Files = Vec<(&'static str, String)>;
        let cases: Vec<(&str, String, Files)> = vec![
            (
                "the parent declares it",
                parent_ref("<relativePath>../corp-parent/pom.xml</relativePath>"),
                vec![("../corp-parent/pom.xml", corp_pom("corp-parent", &literal))],
            ),
            (
                "the default ../pom.xml declares it",
                parent_ref(""),
                vec![("../pom.xml", corp_pom("corp-parent", &literal))],
            ),
            (
                "a relativePath naming the parent's directory",
                parent_ref("<relativePath>../corp-parent</relativePath>"),
                vec![("../corp-parent/pom.xml", corp_pom("corp-parent", &literal))],
            ),
            (
                "the parent's parent declares it",
                parent_ref("<relativePath>../corp-parent/pom.xml</relativePath>"),
                vec![
                    (
                        "../corp-parent/pom.xml",
                        corp_pom(
                            "corp-parent",
                            "<parent><groupId>com.corp</groupId><artifactId>corp-root</artifactId>\
                             <version>3</version><relativePath>../corp-root/pom.xml</relativePath>\
                             </parent>\n",
                        ),
                    ),
                    ("../corp-root/pom.xml", corp_pom("corp-root", &literal)),
                ],
            ),
            (
                "a profile of the parent declares it",
                parent_ref("<relativePath>../corp-parent/pom.xml</relativePath>"),
                vec![(
                    "../corp-parent/pom.xml",
                    corp_pom(
                        "corp-parent",
                        &format!("<profiles><profile><id>p</id>\n{literal}</profile></profiles>\n"),
                    ),
                )],
            ),
            (
                "the parent declares it through a property",
                parent_ref("<relativePath>../corp-parent/pom.xml</relativePath>"),
                vec![(
                    "../corp-parent/pom.xml",
                    corp_pom(
                        "corp-parent",
                        &format!(
                            "<properties><slf4j.version>1.7.36</slf4j.version></properties>\n{}",
                            dependencies(&dep("org.slf4j", "slf4j-api", Some("${slf4j.version}")))
                        ),
                    ),
                )],
            ),
        ];
        for (what, parent, files) in cases {
            let p = managed_pin_under(&parent, "");
            for (rel, text) in files {
                p.write(rel, text);
            }
            let out = run(&p).await;
            assert_refs(&out, &[(SLF4J, UUID_A, WiringMode::Hosted)]);
            assert_eq!(out.unattested.len(), 1, "{what}: {:#?}", out.unattested);
            let mark = &out.unattested[0];
            assert_eq!(mark.kind, UnattestedKind::MavenParentDeclares, "{what}");
            assert_eq!((mark.purl.as_str(), mark.uuid.as_str()), (SLF4J, UUID_A));
            assert!(
                mark.detail.contains("org.slf4j:slf4j-api") && mark.detail.contains("pom.xml"),
                "{what}: {}",
                mark.detail
            );
        }
    }

    /// The managed pin stands where Maven applies it (real Maven 3.9.16 asks
    /// for the patched version in each): no parent declares the GA, the
    /// nearest pom declaring it leaves the version to management, or the
    /// root declares it itself with no version (its declaration replaces an
    /// inherited one).
    #[tokio::test]
    async fn a_managed_pin_no_parent_pom_overrides_is_attested() {
        let literal = dependencies(&dep("org.slf4j", "slf4j-api", Some("1.7.36")));
        let unversioned = dependencies(&dep("org.slf4j", "slf4j-api", None));
        let local = parent_ref("<relativePath>../corp-parent/pom.xml</relativePath>");
        let grandparent = "<parent><groupId>com.corp</groupId><artifactId>corp-root</artifactId>\
                           <version>3</version><relativePath>../corp-root/pom.xml</relativePath>\
                           </parent>\n";
        type Files = Vec<(&'static str, String)>;
        let cases: Vec<(&str, &str, Files)> = vec![
            (
                "the parent chain declares nothing of it",
                "",
                vec![
                    (
                        "../corp-parent/pom.xml",
                        corp_pom("corp-parent", grandparent),
                    ),
                    (
                        "../corp-root/pom.xml",
                        corp_pom(
                            "corp-root",
                            &dependencies(&dep("junit", "junit", Some("4.13.2"))),
                        ),
                    ),
                ],
            ),
            (
                "the parent declares it with no version",
                "",
                vec![(
                    "../corp-parent/pom.xml",
                    corp_pom("corp-parent", &unversioned),
                )],
            ),
            (
                "the parent re-declares it with no version over a literal above",
                "",
                vec![
                    (
                        "../corp-parent/pom.xml",
                        corp_pom("corp-parent", &format!("{grandparent}{unversioned}")),
                    ),
                    ("../corp-root/pom.xml", corp_pom("corp-root", &literal)),
                ],
            ),
            (
                "the root declares it with no version over the parent's literal",
                "<dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId>\
                 </dependency>\n",
                vec![("../corp-parent/pom.xml", corp_pom("corp-parent", &literal))],
            ),
        ];
        for (what, direct, files) in cases {
            let p = managed_pin_under(&local, direct);
            for (rel, text) in files {
                p.write(rel, text);
            }
            let out = run(&p).await;
            assert_refs(&out, &[(SLF4J, UUID_A, WiringMode::Hosted)]);
            assert!(out.unattested.is_empty(), "{what}: {:#?}", out.unattested);
            assert!(out.diagnostics.is_empty(), "{what}: {:#?}", out.diagnostics);
            assert!(out.refs[0].lockfile_basis_ok(), "{what}");
        }
    }

    /// A parent pom that is not in the checkout cannot be read: whether it
    /// declares the GA with a version of its own is unknown, so the pin
    /// attests only from a copy a build resolved, never from the pom alone.
    #[tokio::test]
    async fn a_managed_pin_under_an_unread_parent_needs_the_installed_copy() {
        type Files = Vec<(&'static str, String)>;
        let cases: Vec<(&str, String, Files)> = vec![
            (
                "resolved from a repository (<relativePath/>)",
                parent_ref("<relativePath/>"),
                vec![],
            ),
            ("no ../pom.xml in the checkout", parent_ref(""), vec![]),
            (
                "the pom at the relative path is another project",
                parent_ref(""),
                vec![("../pom.xml", corp_pom("something-else", ""))],
            ),
            (
                "the parent pom does not parse",
                parent_ref(""),
                vec![("../pom.xml", "<project><dependencies>".to_string())],
            ),
            (
                "the parent's own parent is not in the checkout",
                parent_ref(""),
                vec![(
                    "../pom.xml",
                    corp_pom(
                        "corp-parent",
                        "<parent><groupId>org.springframework.boot</groupId>\
                         <artifactId>spring-boot-starter-parent</artifactId>\
                         <version>3.3.0</version><relativePath/></parent>\n",
                    ),
                )],
            ),
        ];
        for (what, parent, files) in cases {
            let p = managed_pin_under(&parent, "");
            for (rel, text) in files {
                p.write(rel, text);
            }
            let out = run(&p).await;
            assert_refs(&out, &[(SLF4J, UUID_A, WiringMode::Hosted)]);
            assert!(out.unattested.is_empty(), "{what}: {:#?}", out.unattested);
            let r = &out.refs[0];
            assert!(
                r.integrity_required && !r.lockfile_basis_ok(),
                "{what}: {r:#?}"
            );
        }

        // A pin the root pom carries on its own declaration is not
        // inherited from anything: the parent is not consulted.
        let p = Project::nested("app");
        p.write(
            "pom.xml",
            pom(&format!(
                "{}<dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
                parent_ref("<relativePath/>"),
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                hosted_repo_a(),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(SLF4J, UUID_A, WiringMode::Hosted)]);
        assert!(out.refs[0].lockfile_basis_ok());
        // Nor is one the root governs through its own versionless
        // declaration.
        let p = managed_pin_under(
            &parent_ref("<relativePath/>"),
            &dep("org.slf4j", "slf4j-api", None),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(SLF4J, UUID_A, WiringMode::Hosted)]);
        assert!(out.refs[0].lockfile_basis_ok());
    }

    #[tokio::test]
    async fn unwired_rewriter_inputs_yield_nothing() {
        for case in [
            "basic",
            "property-version",
            "version-mismatch-skip",
            "transitive-depmgmt",
        ] {
            let p = Project::new();
            p.copy_fixture(&format!("redirect/maven/pom/{case}/input"));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert!(out.diagnostics.is_empty(), "{case}: {:?}", out.diagnostics);
        }
    }

    #[tokio::test]
    async fn checksums_without_the_resolver_switch_pin_nothing() {
        let p = fixture("basic");
        std::fs::remove_file(p.root().join(".mvn/maven.config")).expect("rm maven.config");
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, FX_UUID, WiringMode::Hosted)]);
        assert_eq!(out.refs[0].locked_integrity, None);
        assert!(
            out.refs[0].lockfile_basis_ok(),
            "maven never requires a pin"
        );
    }

    /// Integrity attests only what Maven is known to enforce, judged by the
    /// hosted rewriter's own rule: every `maven.config` setting Maven reads
    /// the summary file by, each a whole-line argument (CRLF and a bare
    /// `-Dk` switch count); a directory spelling the Maven the project
    /// declares reads, and no wrapper Maven older than 3.9.4; and a jar
    /// line in the exact lowercase `<sha256>  <path>` shape. A tolerated
    /// spelling (one space, a `*` marker, uppercase hex) is a line Maven
    /// skips or fails on, so it pins nothing.
    #[tokio::test]
    async fn checksums_attest_only_what_maven_enforces() {
        use crate::formats::maven::trusted_checksums::{
            config_args,
            Basedir::{Launcher, Session},
            SWITCH_KEY,
        };
        let jar = "org/slf4j/slf4j-api/1.7.36-socket.77777777/slf4j-api-1.7.36-socket.77777777.jar";
        // The spelling every enforcing Maven reads, so the rows below that
        // name no Maven turn on the one thing each changes.
        let all = config_args(Session).join("\n");
        let launcher = config_args(Launcher).join("\n");
        let switch = format!("-D{SWITCH_KEY}=true");
        let wrapper = |v: &str| {
            format!("distributionUrl=https://repo/apache-maven/{v}/apache-maven-{v}-bin.zip\n")
        };
        let line = format!("{FX_JAR_SHA}  {jar}\n");
        let upper = FX_JAR_SHA.to_uppercase();
        // (maven.config, the wrapper's Maven, a 4.1.0 root pom, the
        // checksums, attested)
        for (config, wrapper, model_4_1, sums, attests) in [
            (
                config_args(Session).join("\r\n"),
                None,
                false,
                format!("{FX_JAR_SHA}  {jar}\r\n"),
                true,
            ),
            (
                all.replace(&switch, &format!("-D{SWITCH_KEY}")),
                None,
                false,
                format!("# pins\n{FX_JAR_SHA}  {jar}"),
                true,
            ),
            (
                all.clone(),
                Some(wrapper("3.9.4")),
                false,
                line.clone(),
                true,
            ),
            (
                all.clone(),
                Some(wrapper("3.9.3")),
                false,
                line.clone(),
                false,
            ),
            (switch.clone(), None, false, line.clone(), false),
            (
                all.replace(&switch, &format!("-B {switch}")),
                None,
                false,
                line.clone(),
                false,
            ),
            (
                all.replace("originAware=false", "originAware=true"),
                None,
                false,
                line.clone(),
                false,
            ),
            (
                format!("{all}\n-D{SWITCH_KEY}=false"),
                None,
                false,
                line.clone(),
                false,
            ),
            (
                all.clone(),
                None,
                false,
                format!("{FX_JAR_SHA} {jar}\n"),
                false,
            ),
            (
                all.clone(),
                None,
                false,
                format!("{FX_JAR_SHA} *{jar}\n"),
                false,
            ),
            (all.clone(), None, false, format!("{upper}  {jar}\n"), false),
            // The launcher's spelling, which hosted mode writes by default:
            // a Maven 3 the wrapper names enforces it. With no Maven named
            // it is enforced by Maven 3 only, and nothing says which Maven
            // builds the project, so it is not attested.
            (
                launcher.clone(),
                Some(wrapper("3.9.4")),
                false,
                line.clone(),
                true,
            ),
            (
                launcher.clone(),
                Some(wrapper("3.9.16")),
                false,
                line.clone(),
                true,
            ),
            (
                launcher.clone(),
                Some(wrapper("3.9.3")),
                false,
                line.clone(),
                false,
            ),
            (launcher.clone(), None, false, line.clone(), false),
            // A project that declares Maven 4, by its wrapper or by its
            // model alone: Maven 4 reads only the session's spelling.
            (
                launcher.clone(),
                Some(wrapper("4.0.0")),
                false,
                line.clone(),
                false,
            ),
            (launcher.clone(), None, true, line.clone(), false),
            (
                all.clone(),
                Some(wrapper("4.0.0")),
                false,
                line.clone(),
                true,
            ),
            (all.clone(), None, true, line.clone(), true),
        ] {
            let p = fixture("basic");
            p.write(".mvn/maven.config", config.clone());
            if let Some(props) = &wrapper {
                p.write(".mvn/wrapper/maven-wrapper.properties", props.clone());
            }
            if model_4_1 {
                let pom = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
                let newer = pom.replace("<modelVersion>4.0.0", "<modelVersion>4.1.0");
                assert_ne!(newer, pom);
                p.write("pom.xml", newer);
            }
            p.write(".mvn/checksums/checksums.sha256", sums.clone());
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, FX_UUID, WiringMode::Hosted)]);
            assert_eq!(
                out.refs[0].locked_integrity,
                attests.then(|| LockIntegrity::Sha256Hex(FX_JAR_SHA.into())),
                "{config:?} / {wrapper:?} / model 4.1.0: {model_4_1} / {sums:?}"
            );
            // The pin itself never needs the checksum.
            assert!(out.refs[0].lockfile_basis_ok());
        }
    }

    #[tokio::test]
    async fn hosted_pin_resolved_through_a_property_and_crlf() {
        let p = Project::new();
        let text = pom(&format!(
            "<properties>\n<slf4j.version>{}</slf4j.version>\n</properties>\n\
             <dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
            suffixed(UUID_A),
            dep("org.slf4j", "slf4j-api", Some("${slf4j.version}")),
            hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
        ))
        .replace('\n', "\r\n");
        p.write("pom.xml", text);
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
    }

    /// A hosted pin in a reactor root is not attested (#261): a module that
    /// declares the GA with its own literal `<version>` overrides the root's
    /// managed pin, and discovery reads only the root pom. It stays a ref,
    /// so rollback / remove / list still find a pin an older release wrote,
    /// but is marked unattested so `vex` never says not_affected for a
    /// module that still resolves the upstream jar.
    #[tokio::test]
    async fn hosted_pin_in_a_reactor_root_is_not_attested() {
        for reactor in [
            "<modules>\n<module>child</module>\n</modules>\n",
            "<subprojects>\n<subproject>child</subproject>\n</subprojects>\n",
            "<profiles>\n<profile>\n<id>all</id>\n<modules>\n<module>child</module>\n</modules>\n</profile>\n</profiles>\n",
        ] {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "<packaging>pom</packaging>\n{reactor}<dependencyManagement>\n<dependencies>\n{}</dependencies>\n</dependencyManagement>\n<repositories>\n{}</repositories>\n",
                    dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                    hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
                )),
            );
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            assert_eq!(out.unattested.len(), 1, "{reactor}: {:?}", out.unattested);
            let u = &out.unattested[0];
            assert_eq!(u.kind, UnattestedKind::MavenReactorRoot, "{reactor}");
            assert_eq!((u.purl.as_str(), u.uuid.as_str()), (FX_PURL, UUID_A), "{reactor}");
            assert!(u.detail.contains("org.slf4j:slf4j-api"), "{}", u.detail);
        }

        // The single-module control stays attested.
        let p = Project::new();
        p.write("pom.xml", hosted_pom(UUID_A));
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);
    }

    /// The reactor root `com.example:app:1.0.0` over the modules `a` and
    /// `b`, carrying the hosted repository of `UUID_A`.
    fn reactor_root(more: &str) -> String {
        pom(&format!(
            "<packaging>pom</packaging>\n<modules>\n<module>a</module>\n<module>b</module>\n\
             </modules>\n{more}<repositories>\n{}</repositories>\n",
            hosted_repo_a()
        ))
    }

    /// A module of [`reactor_root`] with `body`.
    fn reactor_module(name: &str, body: &str) -> String {
        format!(
            "<project>\n<modelVersion>4.0.0</modelVersion>\n<parent>\n\
             <groupId>com.example</groupId>\n<artifactId>app</artifactId>\n\
             <version>1.0.0</version>\n</parent>\n<artifactId>{name}</artifactId>\n{body}</project>\n"
        )
    }

    fn sources(out: &Discovery) -> Vec<String> {
        let mut files: Vec<String> = out
            .refs
            .iter()
            .map(|r| r.source_file.to_string_lossy().replace('\\', "/"))
            .collect();
        files.sort();
        files
    }

    /// A reactor's pins are found where the reactor planner writes them:
    /// a tagged pin in the pom of the module that selects the version, the
    /// repository in the root. Each pom that carries part of the wiring is
    /// a file of the ref, so rollback and remove undo every one. The patch
    /// is attested while every module that resolves the version is reached.
    #[tokio::test]
    async fn hosted_pin_in_a_reactor_module_is_found_and_attested() {
        let pin = format!(
            "<dependencyManagement>\n<dependencies>\n<!-- socket-patch {UUID_A}: \
             org.slf4j:slf4j-api:1.7.36 -->\n{}</dependencies>\n</dependencyManagement>\n",
            dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A)))
        );
        let p = Project::new();
        p.write("pom.xml", reactor_root(""));
        p.write("a/pom.xml", reactor_module("a", &pin));
        p.write("b/pom.xml", reactor_module("b", ""));
        let out = run(&p).await;
        assert_eq!(sources(&out), ["a/pom.xml", "pom.xml"]);
        assert!(
            out.refs
                .iter()
                .all(|r| (r.purl.as_str(), r.uuid.as_str(), r.mode)
                    == (FX_PURL, UUID_A, WiringMode::Hosted)),
            "{:?}",
            out.refs
        );
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);

        // A module that declares the base version itself is not reached by
        // the pin in its sibling: the patch is found, and not attested.
        p.write(
            "b/pom.xml",
            reactor_module(
                "b",
                &format!(
                    "<dependencies>\n{}</dependencies>\n",
                    dep("org.slf4j", "slf4j-api", Some("1.7.36"))
                ),
            ),
        );
        let out = run(&p).await;
        assert_eq!(sources(&out), ["a/pom.xml", "pom.xml"]);
        assert_eq!(out.unattested.len(), 1, "{:?}", out.unattested);
        let u = &out.unattested[0];
        assert_eq!(u.kind, UnattestedKind::MavenReactorRoot);
        assert!(u.detail.contains("b/pom.xml"), "{}", u.detail);

        // Neither is one that requires the base version as a hard range
        // by a pin of its own or of its parent (#2378): Maven reads the
        // declared version first.
        for pinned in ["pom.xml", "b/pom.xml"] {
            let requiring = format!(
                "<dependencies>\n{}</dependencies>\n",
                dep("org.slf4j", "slf4j-api", Some("[1.7.36]"))
            );
            let (root, b) = match pinned {
                "pom.xml" => (reactor_root(&pin), reactor_module("b", &requiring)),
                _ => (
                    reactor_root(""),
                    reactor_module("b", &format!("{requiring}{pin}")),
                ),
            };
            p.write("pom.xml", root);
            p.write("a/pom.xml", reactor_module("a", ""));
            p.write("b/pom.xml", b);
            let out = run(&p).await;
            assert_eq!(out.unattested.len(), 1, "{pinned}: {:?}", out.unattested);
            let u = &out.unattested[0];
            assert_eq!(u.kind, UnattestedKind::MavenReactorRoot, "{pinned}");
            assert!(
                u.detail.contains("b/pom.xml:") && u.detail.contains("may still build"),
                "{pinned}: {}",
                u.detail
            );
        }
    }

    /// A `${property}` version wired through the property is a pin of the
    /// pom that defines it, read by the declarations of other poms; one
    /// replaced by a recorded literal is a pin of its own pom.
    #[tokio::test]
    async fn hosted_property_pins_of_a_reactor_are_found() {
        let declaring = |version: &str| {
            reactor_module(
                "a",
                &format!(
                    "<dependencies>\n{}</dependencies>\n",
                    dep("org.slf4j", "slf4j-api", Some(version))
                ),
            )
        };
        let p = Project::new();
        p.write(
            "pom.xml",
            reactor_root(&format!(
                "<properties>\n<slf4j.version>{}</slf4j.version>\n</properties>\n",
                suffixed(UUID_A)
            )),
        );
        p.write("a/pom.xml", declaring("${slf4j.version}"));
        p.write("b/pom.xml", reactor_module("b", ""));
        let out = run(&p).await;
        assert_eq!(sources(&out), ["pom.xml"]);
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);

        let p = Project::new();
        p.write("pom.xml", reactor_root(""));
        p.write(
            "a/pom.xml",
            declaring(&suffixed(UUID_A)).replace(
                "</version></dependency>",
                "</version><!-- socket-patch:version ${corp.slf4j} --></dependency>",
            ),
        );
        p.write("b/pom.xml", reactor_module("b", ""));
        let out = run(&p).await;
        assert_eq!(sources(&out), ["a/pom.xml", "pom.xml"]);
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);
    }

    /// A single pom that inherits from a parent pom inside the checkout
    /// (no `<modules>`) may be wired through that parent: the property
    /// the declaration reads, and the repository, sit in the parent's pom.
    /// Both poms are read, and the parent is a file of the ref, so
    /// rollback and remove undo it there.
    #[tokio::test]
    async fn hosted_wiring_in_a_parent_pom_of_the_checkout_is_found() {
        let p = Project::new();
        p.write(
            "pom.xml",
            format!(
                "<project>\n<modelVersion>4.0.0</modelVersion>\n<parent>\n\
                 <groupId>com.example</groupId>\n<artifactId>parent</artifactId>\n\
                 <version>1.0.0</version>\n<relativePath>parent/pom.xml</relativePath>\n\
                 </parent>\n<artifactId>app</artifactId>\n<dependencies>\n{}</dependencies>\n\
                 </project>\n",
                dep("org.slf4j", "slf4j-api", Some("${slf4j.version}"))
            ),
        );
        p.write(
            "parent/pom.xml",
            format!(
                "<project>\n<modelVersion>4.0.0</modelVersion>\n<groupId>com.example</groupId>\n\
                 <artifactId>parent</artifactId>\n<version>1.0.0</version>\n\
                 <packaging>pom</packaging>\n<properties>\n<slf4j.version>{}</slf4j.version>\n\
                 </properties>\n<repositories>\n{}</repositories>\n</project>\n",
                suffixed(UUID_A),
                hosted_repo_a()
            ),
        );
        let out = run(&p).await;
        assert_eq!(sources(&out), ["parent/pom.xml"]);
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);
    }

    /// A reactor one of whose poms cannot be read is still read for the
    /// pins of the others, which stay refs (rollback, remove and list find
    /// them) and are not attested: the unread module may declare the base
    /// version itself.
    #[tokio::test]
    async fn hosted_pins_of_a_reactor_with_an_unread_module_are_found_not_attested() {
        let pin = format!(
            "<dependencyManagement>\n<dependencies>\n<!-- socket-patch {UUID_A}: \
             org.slf4j:slf4j-api:1.7.36 -->\n{}</dependencies>\n</dependencyManagement>\n",
            dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A)))
        );
        let p = Project::new();
        p.write("pom.xml", reactor_root(""));
        p.write("a/pom.xml", reactor_module("a", &pin));
        // (b is listed and missing.)
        let out = run(&p).await;
        assert_eq!(sources(&out), ["a/pom.xml", "pom.xml"]);
        assert_eq!(out.unattested.len(), 1, "{:?}", out.unattested);
        assert_eq!(out.unattested[0].kind, UnattestedKind::MavenReactorRoot);
        assert!(
            out.unattested[0].detail.contains("<module>b</module>"),
            "{}",
            out.unattested[0].detail
        );
    }

    /// A module pom that is there but is not UTF-8 text is not a missing
    /// module: discovery says it cannot read the file, by name, and the
    /// pins of the other poms are refs that are not attested, for that
    /// reason and not for a pom the reactor "does not have".
    #[tokio::test]
    async fn an_undecodable_module_pom_is_reported_unreadable_not_missing() {
        let pin = format!(
            "<dependencyManagement>\n<dependencies>\n<!-- socket-patch {UUID_A}: \
             org.slf4j:slf4j-api:1.7.36 -->\n{}</dependencies>\n</dependencyManagement>\n",
            dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A)))
        );
        let p = Project::new();
        p.write("pom.xml", reactor_root(""));
        p.write("a/pom.xml", reactor_module("a", &pin));
        p.write("b/pom.xml", b"<project>\xff\xfe</project>");
        let out = run(&p).await;
        assert_eq!(sources(&out), ["a/pom.xml", "pom.xml"]);
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNREADABLE]);
        assert!(
            out.diagnostics[0].detail.contains("b/pom.xml"),
            "{:?}",
            out.diagnostics
        );
        assert_eq!(out.unattested.len(), 1, "{:?}", out.unattested);
        let detail = &out.unattested[0].detail;
        assert!(
            detail.contains("b/pom.xml is there but is not UTF-8 text"),
            "{detail}"
        );
        assert!(!detail.contains("has no pom"), "{detail}");
    }

    /// #1809: a Maven 4 (model 4.1.0) `pom`-packaged root listing no
    /// subprojects builds every direct subdirectory holding a `pom.xml`,
    /// so its hosted pin is a reactor's: attested while the root's pin
    /// reaches every subproject, and not once one declares the base
    /// version itself. A 4.0.0 model, no such subdirectory, or discovery
    /// turned off in `.mvn/maven.config` leaves it a single pom, attested.
    #[tokio::test]
    async fn hosted_pin_in_a_maven_4_implicit_reactor_is_weighed_per_subproject() {
        let body = format!(
            "<packaging>pom</packaging>\n<dependencyManagement>\n<dependencies>\n{}</dependencies>\n</dependencyManagement>\n<repositories>\n{}</repositories>\n",
            dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
            hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
        );
        let model_4_1 = pom(&body)
            .replace("POM/4.0.0", "POM/4.1.0")
            .replace("<modelVersion>4.0.0", "<modelVersion>4.1.0");
        let child = "<project xmlns=\"http://maven.apache.org/POM/4.1.0\">\n<modelVersion>4.1.0</modelVersion>\n<parent/>\n<artifactId>child</artifactId>\n</project>\n";
        let declaring = child.replace(
            "</artifactId>",
            &format!(
                "</artifactId>\n<dependencies>\n{}</dependencies>",
                dep("org.slf4j", "slf4j-api", Some("1.7.36"))
            ),
        );
        let off = "-Dmaven.project.discoverSubprojects=false\n";
        for (case, root, files, attested) in [
            (
                "implicit reactor the pin reaches",
                &model_4_1,
                &[("child/pom.xml", child)][..],
                true,
            ),
            (
                "implicit reactor with its own version",
                &model_4_1,
                &[("child/pom.xml", declaring.as_str())][..],
                false,
            ),
            ("no subproject", &model_4_1, &[][..], true),
            (
                "model 4.0.0",
                &pom(&body),
                &[("child/pom.xml", child)][..],
                true,
            ),
            (
                "discovery off",
                &model_4_1,
                &[("child/pom.xml", child), (".mvn/maven.config", off)][..],
                true,
            ),
        ] {
            let p = Project::new();
            p.write("pom.xml", root.clone());
            for (rel, text) in files {
                p.write(rel, text.to_string());
            }
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            if attested {
                assert!(out.unattested.is_empty(), "{case}: {:?}", out.unattested);
            } else {
                assert_eq!(out.unattested.len(), 1, "{case}: {:?}", out.unattested);
                assert_eq!(out.unattested[0].kind, UnattestedKind::MavenReactorRoot);
            }
        }
    }

    /// A classifier copy is its own coordinate: the classifier-less pin
    /// does not retarget it and the grant serves only the main jar. An
    /// executable one (tests, a native build) left at another version keeps
    /// the public, unpatched jar on the classpath, so the pin stays a ref
    /// but is not attested. `sources` / `javadoc` never run and do not.
    #[tokio::test]
    async fn executable_classifier_copy_off_the_pin_is_not_attested() {
        fn project(deps: &str, managed: &str) -> Project {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "<dependencyManagement>\n<dependencies>\n{managed}</dependencies>\n\
                     </dependencyManagement>\n<dependencies>\n{}{deps}</dependencies>\n\
                     <repositories>\n{}</repositories>\n",
                    dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                    hosted_repo_a(),
                )),
            );
            p
        }
        let pin = suffixed(UUID_A);
        let undefined_tests = |v: Option<&str>| {
            decl(
                "${undefined.group}",
                "slf4j-api",
                v,
                "<classifier>tests</classifier>",
            )
        };
        let unattested = [
            // At the base release: the public classifier jar.
            (classified("tests", Some("1.7.36")), String::new()),
            (classified("natives-linux", Some("1.7.36")), String::new()),
            // Another release entirely.
            (classified("tests", Some("1.7.30")), String::new()),
            // Versioned by a classifier-keyed managed entry.
            (
                classified("tests", None),
                classified("tests", Some("1.7.36")),
            ),
            // No version this pom gives it (a parent's): fail closed.
            (classified("tests", None), String::new()),
            // A coordinate property this pom does not define may be the GA.
            (undefined_tests(Some("1.7.36")), String::new()),
            // Version-less copy whose only managed entry reaches the GA
            // through an undefined property: it may manage another GA, so
            // the copy's version may come from outside this pom.
            (classified("tests", None), undefined_tests(Some(&pin))),
            // A type implying an executable classifier (the vendored
            // reactor's rule): `test-jar` is the `tests` jar.
            (typed("test-jar", Some("1.7.36")), String::new()),
        ];
        for (deps, managed) in &unattested {
            let out = run(&project(deps, managed)).await;
            assert_withheld(
                &out,
                UnattestedKind::MavenClassifierUnpatched,
                &["org.slf4j:slf4j-api:"],
                &format!("{deps} {managed}"),
            );
        }

        let attested = [
            // Never executed.
            (classified("sources", Some("1.7.36")), String::new()),
            (classified("javadoc", Some("1.7.36")), String::new()),
            // Already on the patched release.
            (classified("tests", Some(&pin)), String::new()),
            (classified("tests", None), classified("tests", Some(&pin))),
            // Managed only, never declared: nothing resolves it.
            (String::new(), classified("tests", Some("1.7.36"))),
            // No classifier copy at all.
            (String::new(), String::new()),
        ];
        for (deps, managed) in &attested {
            let out = run(&project(deps, managed)).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            assert!(out.unattested.is_empty(), "{deps}: {:?}", out.unattested);
            assert!(out.refs[0].lockfile_basis_ok(), "{deps}");
        }
    }

    #[tokio::test]
    async fn configured_patch_server_origin_is_hosted() {
        let origin = "http://127.0.0.1:4545";
        let p = Project::new().with_origin(origin);
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                hosted_repo(
                    &format!("socket-patch-{UUID_A}"),
                    &format!("{origin}/patch-registry/maven/{TOKEN}/{UUID_A}/maven2")
                ),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
    }

    // ── hosted: negatives ────────────────────────────────────────────────

    #[tokio::test]
    async fn non_socket_host_carrying_the_uuid_is_invalid() {
        let p = Project::new();
        p.write(
            "pom.xml",
            hosted_pom(UUID_A).replace("https://patch.socket.dev", "https://evil.example"),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        // The repository is rejected, so the pin has no candidate either.
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE]
        );
    }

    #[tokio::test]
    async fn placeholder_uuid_leaves_only_the_grant_token_and_is_rejected() {
        // The url's uuid level was templated away: the last uuid-shaped
        // segment is the GRANT TOKEN, which must never become the patch.
        let p = Project::new();
        p.write(
            "pom.xml",
            hosted_pom(UUID_A).replace(
                &format!("/{TOKEN}/{UUID_A}/maven2"),
                &format!("/{TOKEN}/PATCH_UUID/maven2"),
            ),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(diag_codes(&out).contains(&DIAG_REF_INVALID));

        // And a placeholder id is not a uuid either.
        let p = Project::new();
        p.write(
            "pom.xml",
            hosted_pom(UUID_A).replace(&format!("socket-patch-{UUID_A}"), "socket-patch-<uuid>"),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(diag_codes(&out).contains(&DIAG_REF_INVALID));
    }

    #[tokio::test]
    async fn socket_url_under_a_foreign_id_is_invalid() {
        let p = Project::new();
        p.write(
            "pom.xml",
            hosted_pom(UUID_A).replace(&format!("<id>socket-patch-{UUID_A}</id>"), "<id>corp</id>"),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(diag_codes(&out).contains(&DIAG_REF_INVALID));
    }

    #[tokio::test]
    async fn id_and_url_naming_different_patches_is_invalid() {
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_B)),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(diag_codes(&out).contains(&DIAG_REF_INVALID));
        // BOTH patches are recognized: the url's by the sweep, the id's
        // because its element is on the Socket host (a bare name never is),
        // so the `-socket.<hex8>` pin plus the id text cannot revive a
        // ledger record for UUID_A through the raw-text fallback.
        let purl = "pkg:maven/org.slf4j/slf4j-api@1.7.36";
        assert_eq!(out.hosted_claim(purl, UUID_A), Some(false));
        assert_eq!(out.hosted_claim(purl, UUID_B), Some(false));
        // An id on a url OUTSIDE the allowlist (a staging repository) stays
        // the ledger's call.
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                hosted_repo(
                    &format!("socket-patch-{UUID_A}"),
                    &registry_url(UUID_A)
                        .replace("https://patch.socket.dev", "https://staging.example"),
                ),
            )),
        );
        assert_eq!(run(&p).await.hosted_claim(purl, UUID_A), None);
    }

    #[tokio::test]
    async fn suffix_matching_two_repositories_is_unattributable() {
        // Two patches whose uuids share the 8-hex prefix (R6).
        let twin = format!("{}-0000-4000-8000-000000000000", &UUID_A[..8]);
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}</dependencies>\n<repositories>\n{}{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
                hosted_repo(&format!("socket-patch-{twin}"), &registry_url(&twin)),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(diag_codes(&out)
            .iter()
            .all(|c| *c == DIAG_REF_UNATTRIBUTABLE));
        assert!(out.diagnostics.iter().any(|d| d.detail.contains("several")));
    }

    #[tokio::test]
    async fn one_repository_pinned_by_two_packages_is_unattributable() {
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}{}</dependencies>\n<repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                dep("org.slf4j", "slf4j-simple", Some(&suffixed(UUID_A))),
                hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
    }

    #[tokio::test]
    async fn suffixed_pin_without_a_repository_is_unattributable() {
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}</dependencies>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A)))
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
    }

    #[test]
    fn only_main_jar_pins_need_version_resolution_for_literal_coordinates() {
        let pin = suffixed(UUID_A);
        let raw = pom(&format!(
            "<dependencies>\n{}{}{}{}</dependencies>",
            dep("org.example", "plain", Some("1.0")),
            classified("tests", Some(&pin)),
            dep("org.example", "pinned", Some(&pin)),
            dep("org.example", "pinned", None),
        ));
        let parsed = crate::formats::maven::parse_pom(&raw).unwrap();
        assert_eq!(
            super::hosted_pin_candidates(&parsed.deps),
            BTreeSet::from([("org.example", "pinned")])
        );
    }

    #[tokio::test]
    async fn a_pin_with_unresolved_coordinates_can_shadow_a_literal_declaration() {
        for (group, artifact) in [("${group}", "slf4j-api"), ("org.slf4j", "slf4j-${part}")] {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "<dependencyManagement><dependencies>\n{}</dependencies></dependencyManagement>\n\
                     <dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
                    dep(group, artifact, Some(&suffixed(UUID_A))),
                    dep("org.slf4j", "slf4j-api", Some("1.7.36")),
                    hosted_repo_a(),
                )),
            );
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.detail.contains("org.slf4j:slf4j-api carries")),
                "{group}:{artifact}: {:?}",
                out.diagnostics
            );
        }
    }

    #[tokio::test]
    async fn managed_pin_shadowed_by_a_direct_plain_version_is_invalid() {
        // A reverted direct version with the rewriter's depMgmt entry left
        // behind: Maven resolves the direct 1.7.36 from Central.
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencyManagement><dependencies>\n{}</dependencies></dependencyManagement>\n\
                 <dependencies>\n{}</dependencies>\n<repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                dep("org.slf4j", "slf4j-api", Some("1.7.36")),
                hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE]
        );
        // RECOGNIZED: a redirect ledger record for the shadowed pin is dead
        // even though pom.xml still carries the `-socket.<hex8>` pin text.
        assert_eq!(
            out.hosted_claim("pkg:maven/org.slf4j/slf4j-api@1.7.36", UUID_A),
            Some(false)
        );
    }

    #[tokio::test]
    async fn commented_plugin_profile_and_deploy_sections_are_not_wiring() {
        let repo = hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A));
        let pin = dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A)));
        // Commented out, plugin repositories, deploy targets, plugin deps:
        // silently not wiring.
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<!--\n<dependencies>\n{pin}</dependencies>\n<repositories>\n{repo}</repositories>\n-->\n\
                 <pluginRepositories>\n{}</pluginRepositories>\n\
                 <distributionManagement>\n{repo}</distributionManagement>\n\
                 <build><plugins><plugin><artifactId>x</artifactId><dependencies>\n{pin}</dependencies></plugin></plugins></build>\n",
                repo.replace("repository>", "pluginRepository>"),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);

        // A profile is only read when activated: diagnosed, never a ref.
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<profiles><profile><id>patched</id>\n<dependencies>\n{pin}</dependencies>\n\
                 <repositories>\n{repo}</repositories>\n</profile></profiles>\n"
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(!out.diagnostics.is_empty());
        assert!(diag_codes(&out)
            .iter()
            .all(|c| *c == DIAG_REF_UNATTRIBUTABLE));
    }

    /// CDATA is character data to Maven: a vendored `<repository>` (or a
    /// hosted pin) written inside one configures nothing, so the original
    /// GAV resolves from Central — it must never read as wiring. An
    /// unterminated CDATA section makes the pom unparseable.
    #[tokio::test]
    async fn cdata_sections_are_not_wiring() {
        let p = vendored_project(UUID_A);
        let wired = std::fs::read_to_string(p.root().join("pom.xml")).expect("read pom");
        let start = wired.find("<repositories>").expect("repositories");
        let end = wired.find("</repositories>").expect("close") + "</repositories>".len();
        let hidden = format!(
            "{}<description><![CDATA[{}]]></description>{}",
            &wired[..start],
            &wired[start..end],
            &wired[end..]
        );
        p.write("pom.xml", &hidden);
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(
            out.vendored_claim(V_PURL, UUID_A, &v_jar_rel(UUID_A)),
            Some(false),
            "the uuid is still mentioned, so a ledger claim for it is dead"
        );

        let repo = hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A));
        let pin = dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A)));
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<description><![CDATA[<dependencies>\n{pin}</dependencies>\n<repositories>\n\
                 {repo}</repositories>]]></description>\n<!-- <![CDATA[ in a comment -->\n"
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);

        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!("<description><![CDATA[never closed\n{pin}")),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE]);
    }

    #[tokio::test]
    async fn exclusion_coordinates_are_not_the_dependency() {
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n<dependency><exclusions><exclusion><groupId>evil</groupId>\
                 <artifactId>evil</artifactId></exclusion></exclusions>\
                 <groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId>\
                 <version>{}</version></dependency>\n</dependencies>\n<repositories>\n{}</repositories>\n",
                suffixed(UUID_A),
                hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A)),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
    }

    /// A `${property}` groupId / artifactId is read through the pom's own
    /// `<properties>` (#683): a property-named direct declaration keeping
    /// the plain version shadows the managed pin (Maven resolves Central's
    /// jar), and one carrying the suffixed version is the pin.
    #[tokio::test]
    async fn property_coordinates_are_the_declared_ga() {
        let repo = hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A));
        for (props, g, a) in [
            ("<g>org.slf4j</g>", "${g}", "slf4j-api"),
            ("<a>slf4j-api</a>", "org.slf4j", "${a}"),
        ] {
            let shadowed = Project::new();
            shadowed.write(
                "pom.xml",
                pom(&format!(
                    "<properties>{props}</properties>\n\
                     <dependencyManagement><dependencies>\n{}</dependencies></dependencyManagement>\n\
                     <dependencies>\n{}</dependencies>\n<repositories>\n{repo}</repositories>\n",
                    dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                    dep(g, a, Some("1.7.36")),
                )),
            );
            let out = run(&shadowed).await;
            assert_refs(&out, &[]);
            assert!(
                diag_codes(&out).contains(&DIAG_REF_INVALID),
                "{g}:{a}: {:?}",
                out.diagnostics
            );

            let pinned = Project::new();
            pinned.write(
                "pom.xml",
                pom(&format!(
                    "<properties>{props}</properties>\n<dependencies>\n{}</dependencies>\n\
                     <repositories>\n{repo}</repositories>\n",
                    dep(g, a, Some(&suffixed(UUID_A))),
                )),
            );
            let out = run(&pinned).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        }
    }

    /// `.mvn/maven.config`'s `-D` user properties override the pom's own
    /// when Maven interpolates a coordinate: a suffixed pin on a
    /// declaration that Maven reads as another group is not this GA's.
    #[tokio::test]
    async fn coordinate_properties_read_maven_config_overrides() {
        let repo = hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A));
        for (props, config, attested) in [
            ("<g>org.slf4j</g>", "-Dg=com.acme.fork\n", false),
            ("", "-Dg=org.slf4j\n", true),
        ] {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "<properties>{props}</properties>\n<dependencies>\n{}</dependencies>\n\
                     <repositories>\n{repo}</repositories>\n",
                    dep("${g}", "slf4j-api", Some(&suffixed(UUID_A))),
                )),
            );
            p.write(".mvn/maven.config", config);
            let out = run(&p).await;
            let slf4j = out.refs.iter().any(|r| r.purl == FX_PURL);
            assert_eq!(
                slf4j, attested,
                "{config}: {:?} {:?}",
                out.refs, out.diagnostics
            );
        }
    }

    /// Maven gives `.mvn/maven.config`'s `-D` user properties precedence
    /// over the pom's `<properties>` for a `<version>` too (but not over
    /// the model's own `${project.*}`). A pin the pom spells through a
    /// property the build config redefines stays a ref — rollback / remove
    /// / list must still find the pom's wiring — but is not attested: the
    /// build resolves the unpatched jar. A pin only the build config
    /// supplies is no pom.xml wiring at all (hosted mode never writes one,
    /// and rollback / remove never edit `.mvn/maven.config`): diagnosed,
    /// never a ref.
    #[tokio::test]
    async fn version_property_reads_maven_config_overrides() {
        #[derive(Debug, PartialEq)]
        enum Expect {
            Attested,
            Overridden,
            ConfigOnly,
            NoRef,
        }
        let repo = hosted_repo_a();
        let pin = suffixed(UUID_A);
        let by_prop = dep("org.slf4j", "slf4j-api", Some("${slf4j.version}"));
        let by_model = dep("org.slf4j", "slf4j-api", Some("${project.version}"));
        for (value, declared, config, expect) in [
            // The build config moves the pin back to the base release.
            (
                pin.as_str(),
                &by_prop,
                "-Dslf4j.version=1.7.36\n".to_string(),
                Expect::Overridden,
            ),
            (
                pin.as_str(),
                &by_prop,
                "--define slf4j.version=1.7.30\n".to_string(),
                Expect::Overridden,
            ),
            // The build config swaps one Socket pin for another: the pom's
            // pin is still pom.xml wiring, so no config-only diagnostic.
            (
                pin.as_str(),
                &by_prop,
                format!("-Dslf4j.version={}\n", suffixed(UUID_B)),
                Expect::Overridden,
            ),
            // The build config alone supplies the pin.
            (
                "1.7.36",
                &by_prop,
                format!("-Dslf4j.version={pin}\n"),
                Expect::ConfigOnly,
            ),
            // `${project.version}` is the model's (1.0.0), whatever -D says.
            (
                "1.7.36",
                &by_model,
                format!("-Dproject.version={pin}\n"),
                Expect::NoRef,
            ),
            // Unrelated user properties leave the pom's own.
            (
                pin.as_str(),
                &by_prop,
                "-Dother=1\n".to_string(),
                Expect::Attested,
            ),
        ] {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "<properties><slf4j.version>{value}</slf4j.version></properties>\n\
                     <dependencies>\n{declared}</dependencies>\n<repositories>\n{repo}</repositories>\n",
                )),
            );
            p.write(".mvn/maven.config", &config);
            let out = run(&p).await;
            let what = format!(
                "{config}: {:?} {:?} {:?}",
                out.refs, out.unattested, out.diagnostics
            );
            match expect {
                Expect::Attested | Expect::Overridden => {
                    if expect == Expect::Attested {
                        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
                        assert!(out.unattested.is_empty(), "{what}");
                    } else {
                        assert_withheld(
                            &out,
                            UnattestedKind::MavenConfigOverride,
                            &[".mvn/maven.config"],
                            &what,
                        );
                    }
                    assert!(
                        !out.diagnostics
                            .iter()
                            .any(|d| d.detail.contains("only through")),
                        "{what}"
                    );
                }
                Expect::ConfigOnly | Expect::NoRef => {
                    assert_refs(&out, &[]);
                    assert!(out.unattested.is_empty(), "{what}");
                    assert_eq!(
                        out.diagnostics
                            .iter()
                            .any(|d| d.detail.contains(".mvn/maven.config")),
                        expect == Expect::ConfigOnly,
                        "{what}"
                    );
                }
            }
        }
    }

    /// A `<profiles>` declaration of the pinned GA applies whenever that
    /// profile is active, and the hosted rewriter leaves it as written
    /// (`redirect_maven_profile_dependency_unpatched`); vendored mode treats
    /// every profile as live. One that moves the GA's main jar off the pin
    /// keeps the ref (rollback / remove / list still find it) but is never
    /// attested: with the profile on, Maven resolves the unpatched jar. A
    /// profile's `<dependencyManagement>` moves it only where management
    /// governs (a direct literal `<version>` beats it), and an executable
    /// classifier copy — live or in a profile — is judged by the version it
    /// resolves, its own or its classifier-keyed managed one.
    #[tokio::test]
    async fn profile_declaration_off_the_pin_is_not_attested() {
        let repo = hosted_repo_a();
        let pin = suffixed(UUID_A);
        let ga = |v: Option<&str>| dep("org.slf4j", "slf4j-api", v);
        // The live pin: a direct literal, a managed one (governing a
        // version-less declaration), or a direct literal beside a
        // classifier-keyed managed entry at the pin.
        let direct_pin = deps(&ga(Some(&pin)));
        let managed_pin = format!("{}{}", mgmt(&ga(Some(&pin))), deps(&ga(None)));
        let classifier_managed_pin = format!(
            "{}{}",
            mgmt(&classified("tests", Some(&pin))),
            deps(&ga(Some(&pin)))
        );
        let project = |live: &str, profile: &str| {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "{live}<repositories>\n{repo}</repositories>\n\
                     <profiles><profile><id>p</id>\n{profile}</profile></profiles>\n",
                )),
            );
            p
        };
        let profile_kind = UnattestedKind::MavenProfileUnpatched;
        let classifier_kind = UnattestedKind::MavenClassifierUnpatched;
        let tests_unversioned = classified("tests", None);
        let unattested = [
            // The main jar at the base release, another release, one this
            // pom cannot resolve, another Socket pin.
            (&direct_pin, deps(&ga(Some("1.7.36"))), profile_kind),
            (&direct_pin, deps(&ga(Some("1.7.30"))), profile_kind),
            (&direct_pin, deps(&ga(Some("${undefined}"))), profile_kind),
            (
                &direct_pin,
                deps(&ga(Some("1.7.36-socket.88888888"))),
                profile_kind,
            ),
            // Management that governs: the live pin is managed too.
            (&managed_pin, mgmt(&ga(Some("1.7.36"))), profile_kind),
            // A code-carrying type is not the pin's coordinate either: it
            // is an executable variant (`test-jar` is the `tests` jar, see
            // `is_variant` / `is_executable_variant`).
            (
                &direct_pin,
                deps(&typed("test-jar", Some("1.7.36"))),
                classifier_kind,
            ),
            // An executable classifier copy off the pin: its own version,
            // none at all, or a classifier-keyed managed one.
            (
                &direct_pin,
                deps(&classified("tests", Some("1.7.36"))),
                classifier_kind,
            ),
            (&direct_pin, deps(&tests_unversioned), classifier_kind),
            (
                &direct_pin,
                format!(
                    "{}{}",
                    mgmt(&classified("tests", Some("1.7.36"))),
                    deps(&tests_unversioned)
                ),
                classifier_kind,
            ),
            // The profile's classifier management overrides the live one.
            (
                &classifier_managed_pin,
                format!(
                    "{}{}",
                    mgmt(&classified("tests", Some("1.7.36"))),
                    deps(&tests_unversioned)
                ),
                classifier_kind,
            ),
        ];
        for (live, profile, kind) in &unattested {
            let out = run(&project(live, profile)).await;
            assert_withheld(
                &out,
                *kind,
                &["org.slf4j:slf4j-api", "<profiles>"],
                &format!("{live} {profile}"),
            );
        }

        let attested = [
            // No version: the live pin applies.
            (&direct_pin, deps(&ga(None))),
            // The pin itself.
            (&direct_pin, deps(&ga(Some(&pin)))),
            (&managed_pin, mgmt(&ga(Some(&pin)))),
            // Management a direct literal version beats.
            (&direct_pin, mgmt(&ga(Some("1.7.36")))),
            // Another GA.
            (
                &direct_pin,
                deps(&dep("org.slf4j", "slf4j-simple", Some("1.7.36"))),
            ),
            // A non-executable classifier copy, or one on the pin.
            (&direct_pin, deps(&classified("sources", Some("1.7.36")))),
            (&direct_pin, deps(&classified("tests", Some(&pin)))),
            // Classifier management no declaration takes.
            (&direct_pin, mgmt(&classified("tests", Some("1.7.36")))),
            // A version-less classifier copy the live management pins.
            (&classifier_managed_pin, deps(&tests_unversioned)),
            // A pom-typed declaration carries no code.
            (&direct_pin, deps(&typed("pom", Some("1.7.36")))),
            // Profile properties only.
            (
                &direct_pin,
                "<properties><x>1</x></properties>\n".to_string(),
            ),
        ];
        for (live, profile) in &attested {
            let out = run(&project(live, profile)).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            assert!(out.unattested.is_empty(), "{profile}: {:?}", out.unattested);
        }
    }

    /// Whether `out` attests `purl`: a ref no unattested entry withholds.
    fn attests(out: &Discovery, purl: &str) -> bool {
        out.refs.iter().any(|r| {
            r.purl == purl
                && !out
                    .unattested
                    .iter()
                    .any(|u| u.purl == r.purl && u.uuid == r.uuid)
        })
    }

    /// `out` finds the hosted slf4j-api pin for `UUID_A` but withholds it:
    /// exactly one unattested entry, of `kind`, for that pin, whose detail
    /// names every one of `needles` (`case` names the case in a failure).
    #[track_caller]
    fn assert_withheld(out: &Discovery, kind: UnattestedKind, needles: &[&str], case: &str) {
        assert_refs(out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert_eq!(out.unattested.len(), 1, "{case}: {:?}", out.unattested);
        let u = &out.unattested[0];
        assert_eq!(u.kind, kind, "{case}: {}", u.detail);
        assert_eq!(
            (u.purl.as_str(), u.uuid.as_str()),
            (FX_PURL, UUID_A),
            "{case}"
        );
        for needle in needles {
            assert!(
                u.detail.contains(needle),
                "{case}: {needle:?}: {}",
                u.detail
            );
        }
    }

    /// A hosted project pinning slf4j-api through `decl` (a
    /// `<dependencies>` / `<dependencyManagement>` block), with the root
    /// `<properties>` `props` and one `<profile>` per entry of `profiles`
    /// (each a profile body).
    fn property_project(props: &str, decl: &str, profiles: &[&str]) -> Project {
        let repo = hosted_repo_a();
        let profiles: String = profiles
            .iter()
            .enumerate()
            .map(|(i, body)| format!("<profile><id>p{i}</id>\n{body}</profile>\n"))
            .collect();
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<properties>{props}</properties>\n{decl}<repositories>\n{repo}</repositories>\n\
                 <profiles>\n{profiles}</profiles>\n"
            )),
        );
        p
    }

    fn deps(d: &str) -> String {
        format!("<dependencies>\n{d}</dependencies>\n")
    }

    fn mgmt(d: &str) -> String {
        format!("<dependencyManagement>{}</dependencyManagement>\n", deps(d))
    }

    fn direct_decl(version: &str) -> String {
        deps(&dep("org.slf4j", "slf4j-api", Some(version)))
    }

    /// A pin spelled through a property is what Maven resolves only while
    /// no active profile's `<properties>` redefines that property (or one
    /// it names) to anything else: Maven merges an active profile's
    /// properties over the pom's own before it interpolates the
    /// `<version>`. Vendored mode refuses to pin over such a property
    /// (`version_override`), so the ref stays (rollback / remove / list
    /// find it) but is never attested. User properties
    /// (`.mvn/maven.config`) win over every profile's.
    #[tokio::test]
    async fn profile_properties_redefining_a_pin_property_are_not_attested() {
        let pin = suffixed(UUID_A);
        let v = |value: &str| format!("<slf4j.version>{value}</slf4j.version>");
        let w = |value: &str| format!("<w>{value}</w>");
        let direct = direct_decl("${slf4j.version}");
        let managed = format!(
            "{}{}",
            mgmt(&dep("org.slf4j", "slf4j-api", Some("${slf4j.version}"))),
            deps(&dep("org.slf4j", "slf4j-api", None)),
        );
        let withheld = [
            // The base release.
            (v(&pin), &direct, vec![in_props(&v("1.7.36"))]),
            (v(&pin), &managed, vec![in_props(&v("1.7.36"))]),
            // Through a property the pin's property names.
            (v("${w}") + &w(&pin), &direct, vec![in_props(&w("1.7.30"))]),
            // A value this pom cannot resolve, or a cycle.
            (v(&pin), &direct, vec![in_props(&v("${undefined}"))]),
            (v(&pin), &direct, vec![in_props(&v("${slf4j.version}"))]),
            // Two profiles that move the pin only together.
            (
                v(&pin) + &w(&pin),
                &direct,
                vec![in_props(&v("${w}")), in_props(&w("1.7.36"))],
            ),
        ];
        for (root, decl, profiles) in &withheld {
            let profiles: Vec<&str> = profiles.iter().map(String::as_str).collect();
            let out = run(&property_project(root, decl, &profiles)).await;
            assert_withheld(
                &out,
                UnattestedKind::MavenProfileUnpatched,
                &["org.slf4j:slf4j-api", "<properties>"],
                &format!("{root} {decl} {profiles:?}"),
            );
        }

        for (root, profile, config) in [
            // The pin itself, or an unrelated property.
            (v(&pin), in_props(&v(&pin)), None),
            (v(&pin), in_props("<x>1</x>"), None),
            (v("${w}") + &w(&pin), in_props(&w(&pin)), None),
            // A user property wins over every profile's.
            (
                v(&pin),
                in_props(&v("1.7.36")),
                Some(format!("-Dslf4j.version={pin}\n")),
            ),
        ] {
            let p = property_project(&root, &direct, &[&profile]);
            if let Some(config) = &config {
                p.write(".mvn/maven.config", config);
            }
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            assert!(
                attests(&out, FX_PURL),
                "{root} {profile}: {:?}",
                out.unattested
            );
        }
    }

    /// A `<profiles>` declaration's `${property}` version reads its own
    /// profile's `<properties>` first: that profile is active whenever the
    /// declaration applies.
    #[tokio::test]
    async fn profile_declaration_reads_its_own_profile_properties() {
        let pin = suffixed(UUID_A);
        let profile = |value: &str| {
            format!(
                "<properties><slf4j.version>{value}</slf4j.version></properties>\n\
                 <dependencies>\n{}</dependencies>\n",
                dep("org.slf4j", "slf4j-api", Some("${slf4j.version}"))
            )
        };
        let direct = direct_decl(&pin);
        for (root, own, attested) in [
            // The root resolves the pin, the profile the base release.
            (pin.as_str(), "1.7.36", false),
            // The root resolves the base release, the profile the pin.
            ("1.7.36", pin.as_str(), true),
        ] {
            let p = property_project(
                &format!("<slf4j.version>{root}</slf4j.version>"),
                &direct,
                &[&profile(own)],
            );
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            assert_eq!(
                attests(&out, FX_PURL),
                attested,
                "{own}: {:?}",
                out.unattested
            );
        }
    }

    /// One `property_project` case: root `<properties>`, the declarations,
    /// each profile's body, `.mvn/maven.config`.
    type CoordinateCase = (String, String, Vec<String>, Option<String>);

    /// Runs `case` and checks the slf4j-api ref is found, and attested
    /// exactly when `attested` (else withheld as a profile override naming
    /// the GA and the profile `<properties>`).
    async fn assert_coordinate_case(case: &CoordinateCase, attested: bool) {
        let (props, decl, profiles, config) = case;
        let profiles: Vec<&str> = profiles.iter().map(String::as_str).collect();
        let p = property_project(props, decl, &profiles);
        if let Some(config) = config {
            p.write(".mvn/maven.config", config);
        }
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        if attested {
            assert!(
                attests(&out, FX_PURL),
                "{props} {decl} {profiles:?}: {:?}",
                out.unattested
            );
            return;
        }
        assert_eq!(
            out.unattested.len(),
            1,
            "{props} {decl} {profiles:?}: {:?}",
            out.unattested
        );
        let u = &out.unattested[0];
        // A retargeted classifier copy is weighed as one.
        assert!(
            matches!(
                u.kind,
                UnattestedKind::MavenProfileUnpatched | UnattestedKind::MavenClassifierUnpatched
            ),
            "{decl}: {:?}",
            u.kind
        );
        assert_eq!((u.purl.as_str(), u.uuid.as_str()), (FX_PURL, UUID_A));
        assert!(
            u.detail.contains("org.slf4j:slf4j-api")
                && u.detail.contains("<properties>")
                && u.detail.contains("coordinates"),
            "{}",
            u.detail
        );
    }

    fn in_props(body: &str) -> String {
        format!("<properties>{body}</properties>\n")
    }

    /// A pin declared through a `${property}` groupId or artifactId is the
    /// pin of that GA only while no active profile's `<properties>`
    /// redefine the property (or one it names): Maven merges them over the
    /// pom's own before it interpolates the coordinates, so with such a
    /// profile active the pin names another package and slf4j-api resolves
    /// from wherever else it is declared (here: transitively, unpinned).
    #[tokio::test]
    async fn profile_properties_moving_the_pinned_coordinates_are_not_attested() {
        let pin = suffixed(UUID_A);
        let direct = |g: &str, a: &str| deps(&dep(g, a, Some(&pin)));
        let managed = mgmt(&dep("${g}", "slf4j-api", Some(&pin)));
        let case = |props: &str, decl: &str, profiles: &[&str], config: Option<&str>| {
            (
                props.to_string(),
                decl.to_string(),
                profiles.iter().map(|p| in_props(p)).collect::<Vec<_>>(),
                config.map(str::to_string),
            )
        };
        let g = "<g>org.slf4j</g>";
        let by_group = direct("${g}", "slf4j-api");
        let withheld = [
            // The groupId, the artifactId, or a managed pin.
            case(g, &by_group, &["<g>org.other</g>"], None),
            case(
                "<a>slf4j-api</a>",
                &direct("org.slf4j", "${a}"),
                &["<a>slf4j-simple</a>"],
                None,
            ),
            case(g, &managed, &["<g>org.other</g>"], None),
            // Through a property the coordinate's names, or partly literal.
            case(
                "<g>${vendor}</g><vendor>org.slf4j</vendor>",
                &by_group,
                &["<vendor>org.other</vendor>"],
                None,
            ),
            case(
                "<v>slf4j</v>",
                &direct("org.${v}", "${v}-api"),
                &["<v>log4j</v>"],
                None,
            ),
            // A value this pom cannot resolve, or a cycle.
            case(g, &by_group, &["<g>${undefined}</g>"], None),
            case(g, &by_group, &["<g>${g}</g>"], None),
            // Two profiles that move it only together.
            case(
                "<g>org.slf4j</g><w>org.slf4j</w>",
                &by_group,
                &["<g>${w}</g>", "<w>org.other</w>"],
                None,
            ),
            // A user property in the chain does not fix a name above it.
            case(
                "<g>${vendor}</g>",
                &by_group,
                &["<g>org.other</g>"],
                Some("-Dvendor=org.slf4j\n"),
            ),
        ];
        for c in &withheld {
            assert_coordinate_case(c, false).await;
        }
        let attested = [
            // The same GA, or an unrelated property.
            case(g, &by_group, &["<g>org.slf4j</g>"], None),
            case(g, &by_group, &["<x>org.other</x>"], None),
            // A user property wins over every profile's.
            case(g, &by_group, &["<g>org.other</g>"], Some("-Dg=org.slf4j\n")),
            case(
                "<g>${vendor}</g><vendor>org.other</vendor>",
                &by_group,
                &["<vendor>org.another</vendor>"],
                Some("-Dvendor=org.slf4j\n"),
            ),
        ];
        for c in &attested {
            assert_coordinate_case(c, true).await;
        }
    }

    /// Another declaration whose `${property}` coordinates name another
    /// package while no profile is active but slf4j-api once a profile's
    /// `<properties>` redefine them overrides the pin with its own version
    /// whenever that profile is active. So does one inside a profile whose
    /// own `<properties>` make it slf4j-api.
    #[tokio::test]
    async fn profile_properties_turning_a_declaration_into_the_pinned_ga_are_not_attested() {
        let pin = suffixed(UUID_A);
        let pinned = dep("org.slf4j", "slf4j-api", Some(&pin));
        let with = |other: &str| format!("<dependencies>\n{pinned}{other}</dependencies>\n");
        let other = |v: Option<&str>| dep("${h}", "slf4j-api", v);
        let other_with = |v: &str, tail: &str| decl("${h}", "slf4j-api", Some(v), tail);
        let classified = |c: &str, v: Option<&str>| {
            decl(
                "${h}",
                "slf4j-api",
                v,
                &format!("<classifier>{c}</classifier>"),
            )
        };
        let h = "<h>org.other</h>";
        let to_slf4j = in_props("<h>org.slf4j</h>");
        let case = |props: &str, decl: String, profiles: Vec<String>, config: Option<&str>| {
            (
                props.to_string(),
                decl,
                profiles,
                config.map(str::to_string),
            )
        };
        let withheld = [
            // The base release, or another one.
            case(
                h,
                with(&other(Some("1.7.36"))),
                vec![to_slf4j.clone()],
                None,
            ),
            case(
                h,
                with(&other(Some("1.7.30"))),
                vec![to_slf4j.clone()],
                None,
            ),
            // An empty `<type>` is Maven's default, `jar`.
            case(
                h,
                with(&other_with("1.7.30", "<type></type>")),
                vec![to_slf4j.clone()],
                None,
            ),
            // Managed, where management governs the pin.
            case(
                h,
                deps(&dep("org.slf4j", "slf4j-api", None))
                    + &mgmt(&format!("{pinned}{}", other(Some("1.7.36")))),
                vec![to_slf4j.clone()],
                None,
            ),
            // A version the same profile moves too.
            case(
                &format!("{h}<v>2.0.0</v>"),
                with(&other(Some("${v}"))),
                vec![in_props("<h>org.slf4j</h><v>1.7.36</v>")],
                None,
            ),
            // A value the pom cannot resolve may be slf4j-api.
            case(
                h,
                with(&other(Some("1.7.36"))),
                vec![in_props("<h>${undefined}</h>")],
                None,
            ),
            // An executable classifier copy, with or without a version.
            case(
                h,
                with(&classified("tests", Some("1.7.36"))),
                vec![to_slf4j.clone()],
                None,
            ),
            case(
                h,
                with(&classified("tests", None)),
                vec![to_slf4j.clone()],
                None,
            ),
            // A `test-jar` is the `tests` classifier copy.
            case(
                h,
                with(&other_with("1.7.36", "<type>test-jar</type>")),
                vec![to_slf4j.clone()],
                None,
            ),
            // A type with an explicit classifier: that classifier's copy.
            case(
                h,
                with(&other_with(
                    "1.7.30",
                    "<type>test-jar</type><classifier>tests</classifier>",
                )),
                vec![to_slf4j.clone()],
                None,
            ),
            // Through a user property lower in the chain.
            case(
                "<h>${corp}</h>",
                with(&other(Some("1.7.36"))),
                vec![to_slf4j.clone()],
                Some("-Dcorp=org.other\n"),
            ),
        ];
        for c in &withheld {
            assert_coordinate_case(c, false).await;
        }
        // A profile declaration its own profile's properties retarget: it
        // is read under its own profile, so it is a profile declaration of
        // the GA itself.
        let own = property_project(
            h,
            &with(""),
            &[&(to_slf4j.clone() + &deps(&other(Some("1.7.36"))))],
        );
        let out = run(&own).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        let kinds: Vec<_> = out.unattested.iter().map(|u| u.kind).collect();
        assert_eq!(
            kinds,
            [UnattestedKind::MavenProfileUnpatched],
            "{:?}",
            out.unattested
        );
        let attested = [
            // No version of its own: the live pin applies.
            case(h, with(&other(None)), vec![to_slf4j.clone()], None),
            // Managed, while a direct version (the pin) governs.
            case(
                h,
                deps(&pinned) + &mgmt(&other(Some("1.7.36"))),
                vec![to_slf4j.clone()],
                None,
            ),
            // A non-executable classifier copy, or another type.
            case(
                h,
                with(&classified("sources", Some("1.7.36"))),
                vec![to_slf4j.clone()],
                None,
            ),
            case(
                h,
                with(&other_with("1.7.36", "<type>pom</type>")),
                vec![to_slf4j.clone()],
                None,
            ),
            case(
                h,
                with(&other_with("1.7.36", "<type>war</type>")),
                vec![to_slf4j.clone()],
                None,
            ),
            // The same profile moves its coordinates and its version onto
            // the pin: read together, it declares the pin there.
            case(
                &format!("{h}<v>2.0.0</v>"),
                with(&other(Some("${v}"))),
                vec![in_props(&format!("<h>org.slf4j</h><v>{pin}</v>"))],
                None,
            ),
            // A user property wins over every profile's.
            case(
                h,
                with(&other(Some("1.7.36"))),
                vec![to_slf4j.clone()],
                Some("-Dh=org.other\n"),
            ),
        ];
        for c in &attested {
            assert_coordinate_case(c, true).await;
        }
    }

    /// Coordinate properties that cannot make any declaration the pinned
    /// GA, or move the pin off it, withhold nothing: a profile moving an
    /// unrelated package to another unrelated one, a partly undefined
    /// coordinate no profile touches, and a profile property no coordinate
    /// names.
    #[tokio::test]
    async fn unrelated_coordinate_properties_do_not_withhold() {
        let pin = suffixed(UUID_A);
        let pinned = dep("org.slf4j", "slf4j-api", Some(&pin));
        let with = |other: &str| format!("<dependencies>\n{pinned}{other}</dependencies>\n");
        let none: Option<String> = None;
        for case in [
            (
                "<h>org.other</h>".to_string(),
                with(&dep("${h}", "slf4j-api", Some("1.7.36"))),
                vec![in_props("<h>org.third</h>")],
                none.clone(),
            ),
            (
                "<h>org.other</h>".to_string(),
                with(&dep("org.slf4j", "${h}", Some("1.7.36"))),
                vec![in_props("<h>slf4j-simple</h>")],
                none.clone(),
            ),
            (
                "<h>com.corp</h>".to_string(),
                with(&dep("${h}.${undefined}", "slf4j-api", Some("1.7.36"))),
                vec![in_props("<x>1</x>")],
                none.clone(),
            ),
            (
                "<h>org.other</h><x>1</x>".to_string(),
                with(&dep("${h}", "slf4j-api", Some("1.7.36"))),
                vec![in_props("<x>2</x>")],
                none.clone(),
            ),
            (
                "<g>org.slf4j</g>".to_string(),
                deps(&dep("${g}", "slf4j-api", Some(&pin))),
                vec![in_props("<x>org.other</x>")],
                none.clone(),
            ),
            // A profile declaration whose groupId only its own profile's
            // `<properties>` define, as another group: whenever it is
            // read, it names that group.
            (
                String::new(),
                with(""),
                vec![in_props("<g>org.other</g>") + &deps(&dep("${g}", "slf4j-api", Some("2.0")))],
                none.clone(),
            ),
        ] {
            assert_coordinate_case(&case, true).await;
        }
    }

    /// A `${property}` version resolves through every property it names,
    /// with user properties first at each level, as Maven interpolates; a
    /// cycle, or a chain deeper than the vendored reactor follows, is
    /// never a pin.
    #[tokio::test]
    async fn version_property_resolves_through_nested_properties() {
        let pin = suffixed(UUID_A);
        // `<p0>${p1}</p0>` ... `<p{links-1}>{end}</p{links-1}>`.
        let chain = |links: usize, end: &str| -> String {
            (0..links)
                .map(|i| {
                    let value = if i + 1 == links {
                        end.to_string()
                    } else {
                        format!("${{p{}}}", i + 1)
                    };
                    format!("<p{i}>{value}</p{i}>")
                })
                .collect()
        };
        let split = format!(
            "<p0>${{p1}}-socket.${{p2}}</p0><p1>1.7.36</p1><p2>{}</p2>",
            &UUID_A[..8]
        );
        let user_pin = format!("-Dp1={pin}\n");
        for (props, config, attested) in [
            (chain(2, &pin), None, true),
            (chain(3, &pin), None, true),
            (split, None, true),
            // The deepest chain the vendored reactor resolves, and one more.
            (chain(16, &pin), None, true),
            (chain(17, &pin), None, false),
            // A user property redefines a nested one: off the pin, or onto
            // a Socket version only the build config supplies (never a
            // pom.xml ref).
            (chain(2, &pin), Some("-Dp1=1.7.36\n"), false),
            (chain(2, "1.7.36"), Some(user_pin.as_str()), false),
            // A cycle.
            ("<p0>${p1}</p0><p1>${p0}</p1>".to_string(), None, false),
            ("<p0>${p0}</p0>".to_string(), None, false),
        ] {
            let p = property_project(&props, &direct_decl("${p0}"), &[]);
            if let Some(config) = config {
                p.write(".mvn/maven.config", config);
            }
            let out = run(&p).await;
            assert_eq!(
                attests(&out, FX_PURL),
                attested,
                "{props} {config:?}: {:?} {:?} {:?}",
                out.refs,
                out.unattested,
                out.diagnostics
            );
        }
    }

    /// A versioned declaration whose coordinate is a property this pom
    /// does not define may be the pinned GA, so the pin is not attested
    /// past it (#683).
    #[tokio::test]
    async fn undefined_coordinate_property_is_not_attested_past() {
        let repo = hosted_repo(&format!("socket-patch-{UUID_A}"), &registry_url(UUID_A));
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencyManagement><dependencies>\n{}</dependencies></dependencyManagement>\n\
                 <dependencies>\n{}</dependencies>\n<repositories>\n{repo}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                dep("${parent.g}", "slf4j-api", Some("1.7.36")),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            diag_codes(&out).contains(&DIAG_REF_INVALID),
            "{:?}",
            out.diagnostics
        );
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.detail.contains("org.slf4j:slf4j-api") && d.detail.contains("1.7.36")),
            "{:?}",
            out.diagnostics
        );

        // A placeholder that cannot be the GA (a non-jar type, or literal
        // text around the reference that differs) does not.
        for other in [
            "<dependency><groupId>${parent.g}</groupId><artifactId>${bom}</artifactId>\
             <version>3</version><type>pom</type><scope>import</scope></dependency>",
            "<dependency><groupId>${parent.g}</groupId><artifactId>${a}-core</artifactId>\
             <version>3</version></dependency>",
        ] {
            let p = Project::new();
            p.write(
                "pom.xml",
                pom(&format!(
                    "<dependencies>\n{}{other}\n</dependencies>\n<repositories>\n{repo}</repositories>\n",
                    dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_A))),
                )),
            );
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        }
    }

    #[tokio::test]
    async fn unsafe_coordinates_on_a_socket_pin_are_invalid() {
        let p = Project::new();
        p.write(
            "pom.xml",
            hosted_pom(UUID_A).replace(
                "<groupId>org.slf4j</groupId>",
                "<groupId>../../etc</groupId>",
            ),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(diag_codes(&out).contains(&DIAG_REF_INVALID));
    }

    #[tokio::test]
    async fn registry_only_pom_yields_nothing() {
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencies>\n{}{}</dependencies>\n<repositories>\n{}</repositories>\n",
                dep("org.slf4j", "slf4j-api", Some("1.7.36")),
                dep("com.google.guava", "guava", Some("33.0.0-jre")),
                hosted_repo(
                    "corp-mirror",
                    "https://nexus.corp.example/repository/maven-public/"
                ),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    #[tokio::test]
    async fn malformed_pom_is_a_diagnostic_not_a_panic() {
        for text in [
            "not xml at all".to_string(),
            "{\"project\": true}".to_string(),
            "<project><repositories><repository><id>socket-patch-x".to_string(),
            hosted_pom(UUID_A).replace("</dependency>", ""),
            hosted_pom(UUID_A).replace("</project>", ""),
            "<project>\u{00e9}<!-- \u{1F600} unterminated".to_string(),
        ] {
            let p = Project::new();
            p.write("pom.xml", &text);
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE], "{text}");
            assert!(out.diagnostics[0].detail.contains("pom.xml"));
        }
        // Non-UTF-8 bytes: unreadable, still no panic.
        let p = Project::new();
        p.write("pom.xml", b"<project>\xff\xfe</project>");
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNREADABLE]);
    }

    /// Scanner shapes no other test reaches: an incomplete dependency, a
    /// dependency nested in another, a self-closing `<repository/>`,
    /// non-property tags in `<properties>`, profile-scoped properties — none
    /// of which disturbs the real wiring — and the scanner's three
    /// unterminated-tag refusals.
    #[tokio::test]
    async fn pom_scanner_edge_shapes() {
        let extras = "<properties><a:b>x</a:b><bad name/><v>1.0</v></properties>\n\
             <profiles><profile><properties><v>9</v></properties></profile></profiles>\n\
             <repositories><repository/></repositories>\n\
             <dependencies><dependency><groupId>g</groupId></dependency>\n\
             <dependency><groupId>o</groupId><artifactId>n</artifactId>\
             <dependency>x</dependency></dependency></dependencies>\n";
        let p = Project::new();
        p.write(
            "pom.xml",
            hosted_pom(UUID_A).replace("</project>", &format!("{extras}</project>")),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);

        for text in [
            pom("<properties><v</properties>\n"),
            pom("<properties><v>1</properties>\n"),
            format!("{}<dependency ", pom("")),
        ] {
            let p = Project::new();
            p.write("pom.xml", &text);
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE], "{text}");
        }
    }

    #[tokio::test]
    async fn no_pom_is_silent() {
        let out = run(&Project::new()).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty());
    }

    // ── vendored ─────────────────────────────────────────────────────────

    const V_PURL: &str = "pkg:maven/org.apache.commons/commons-text@1.10.0";

    fn v_jar_rel(uuid: &str) -> String {
        format!(".socket/vendor/maven/{uuid}/org/apache/commons/commons-text/1.10.0/commons-text-1.10.0.jar")
    }

    fn project_pom(version: &str) -> String {
        pom(&format!(
            "  <dependencies>\n{}  </dependencies>\n",
            dep("org.apache.commons", "commons-text", Some(version))
        ))
    }

    const V_JAR: &[u8] = b"PK\x03\x04jar";

    fn v_jar_sha1() -> String {
        use sha1::{Digest as _, Sha1};
        hex::encode(Sha1::digest(V_JAR))
    }

    /// A project wired exactly as the pre-v5 single-pom backend left it (a
    /// `<repositories>` section before `</project>`), with the committed
    /// maven2 tree: VEX still reads such a legacy ledger.
    fn vendored_project(uuid: &str) -> Project {
        let p = Project::new();
        let pom = project_pom("1.10.0");
        let at = pom.rfind("</project>").expect("project close");
        let wired = format!(
            "{}  <repositories>\n    <repository>\n      <id>socket-patch-vendor-{uuid}</id>\n      \
             <url>file://${{project.basedir}}/.socket/vendor/maven/{uuid}</url>\n      \
             <releases>\n        <enabled>true</enabled>\n        \
             <checksumPolicy>fail</checksumPolicy>\n      </releases>\n      <snapshots>\n        \
             <enabled>false</enabled>\n      </snapshots>\n    </repository>\n  </repositories>\n{}",
            &pom[..at],
            &pom[at..]
        );
        p.write("pom.xml", wired);
        let jar = v_jar_rel(uuid);
        p.write(&jar, V_JAR);
        p.write(&format!("{jar}.sha1"), v_jar_sha1());
        p.write(&jar.replace(".jar", ".pom"), b"<project/>");
        p.write(
            &format!(".socket/vendor/maven/{uuid}/socket-patch.vendor.json"),
            b"{}",
        );
        p
    }

    /// `vendored_project(UUID_A)` with its wired pom.xml passed through
    /// `edit`.
    fn vendored_project_with(edit: impl FnOnce(&str) -> String) -> Project {
        let p = vendored_project(UUID_A);
        let wired = std::fs::read_to_string(p.root().join("pom.xml")).expect("read pom");
        p.write("pom.xml", edit(&wired));
        p
    }

    /// `pom` with `extra` spliced in just before its closing `</project>`.
    fn before_close(pom: &str, extra: &str) -> String {
        let at = pom.rfind("</project>").expect("project close");
        format!("{}{extra}{}", &pom[..at], &pom[at..])
    }

    #[tokio::test]
    async fn vendor_backend_wiring_yields_the_committed_jar() {
        let p = vendored_project(UUID_A);
        let out = run(&p).await;
        assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        let r = &out.refs[0];
        assert_eq!(r.artifact_rel.as_deref(), Some(v_jar_rel(UUID_A).as_str()));
        assert_eq!(r.source_file, std::path::PathBuf::from("pom.xml"));
        assert_eq!(r.locked_integrity, None);
        assert!(!r.lockfile_basis_ok());
    }

    /// The retired vendored wiring serves the ORIGINAL GAV, main jar only:
    /// a profile that moves the GA to another version bypasses it whenever
    /// it is active, and an executable classifier copy (live or in a
    /// profile, at any version) resolves from the next repository — the
    /// public jar. The ref stays but is not attested.
    #[tokio::test]
    async fn vendored_ref_bypassed_by_a_profile_or_classifier_is_not_attested() {
        let classified = |c: &str, v: &str| {
            let tail = format!("<classifier>{c}</classifier>");
            decl("org.apache.commons", "commons-text", Some(v), &tail)
        };
        let in_profile = |d: &str| {
            format!(
                "<profiles><profile><id>p</id><dependencies>\n{d}</dependencies></profile></profiles>\n"
            )
        };
        for (extra, kind) in [
            (
                in_profile(&dep("org.apache.commons", "commons-text", Some("1.10.1"))),
                Some(UnattestedKind::MavenProfileUnpatched),
            ),
            (
                in_profile(&dep("org.apache.commons", "commons-text", Some("1.10.0"))),
                None,
            ),
            (
                deps(&classified("tests", "1.10.0")),
                Some(UnattestedKind::MavenClassifierUnpatched),
            ),
            (
                in_profile(&classified("tests", "1.10.0")),
                Some(UnattestedKind::MavenClassifierUnpatched),
            ),
            (deps(&classified("sources", "1.10.0")), None),
        ] {
            let p = vendored_project_with(|wired| before_close(wired, &extra));
            let out = run(&p).await;
            assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
            let kinds: Vec<_> = out.unattested.iter().map(|u| u.kind).collect();
            assert_eq!(kinds, kind.into_iter().collect::<Vec<_>>(), "{extra}");
        }
    }

    /// The same for a profile's `<properties>` that move a `${property}`
    /// version of the vendored GA off the vendored version.
    #[tokio::test]
    async fn vendored_ref_under_profile_properties_is_not_attested() {
        // `root` is the pom's own `<properties>`; none leaves `${ct}` to a
        // parent pom this reader never sees, which may give the vendored
        // version, while the profile's value is known.
        for (root, version, attested) in [
            ("<properties><ct>1.10.0</ct></properties>", "1.10.1", false),
            ("<properties><ct>1.10.0</ct></properties>", "1.10.0", true),
            ("", "1.10.1", false),
            ("", "1.10.0", true),
        ] {
            let p = vendored_project_with(|wired| {
                before_close(
                    &wired.replace("<version>1.10.0</version>", "<version>${ct}</version>"),
                    &format!(
                        "{root}\n<profiles><profile><id>p</id>\
                         <properties><ct>{version}</ct></properties></profile></profiles>\n"
                    ),
                )
            });
            let out = run(&p).await;
            assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
            assert_eq!(
                attests(&out, V_PURL),
                attested,
                "{root:?} {version}: {:?}",
                out.unattested
            );
        }
    }

    /// The pre-v5 vendored repository serves only the original GAV's main
    /// jar, so an executable classifier copy a profile's `<properties>`
    /// retarget onto the vendored GA comes from the next repository even at
    /// the vendored version; a non-executable one does not
    /// withhold.
    #[tokio::test]
    async fn vendored_ref_under_a_retargeted_classifier_copy_is_not_attested() {
        for (classifier, attested) in [("tests", false), ("sources", true)] {
            let copy = format!(
                "<dependency><groupId>${{h}}</groupId><artifactId>commons-text</artifactId>\
                 <version>1.10.0</version><classifier>{classifier}</classifier></dependency>\n  \
                 </dependencies>"
            );
            let p = vendored_project_with(|wired| {
                before_close(
                    &wired.replacen("</dependencies>", &copy, 1),
                    "<properties><h>org.other</h></properties>\n<profiles><profile><id>p</id>\
                     <properties><h>org.apache.commons</h></properties></profile></profiles>\n",
                )
            });
            let out = run(&p).await;
            assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
            assert_eq!(
                attests(&out, V_PURL),
                attested,
                "{classifier}: {:?}",
                out.unattested
            );
            if !attested {
                let u = &out.unattested[0];
                assert_eq!(u.kind, UnattestedKind::MavenClassifierUnpatched);
                assert!(
                    u.detail.contains("coordinates") && u.detail.contains("profile p"),
                    "{}",
                    u.detail
                );
            }
        }
    }

    /// A `${project.version}` is the project's own `<version>`, which may
    /// itself be spelled through a property (`${revision}`, Maven's
    /// CI-friendly versions): a profile or a `-D` user property that
    /// redefines that property moves the model reference too.
    #[tokio::test]
    async fn model_references_move_with_the_properties_they_are_spelled_through() {
        let pin = suffixed(UUID_A);
        let repo = hosted_repo_a();
        let project = |revision: &str, profile: &str| {
            let p = Project::new();
            p.write(
                "pom.xml",
                format!(
                    "<?xml version=\"1.0\"?>\n<project>\n<modelVersion>4.0.0</modelVersion>\n\
                     <groupId>com.example</groupId><artifactId>app</artifactId>\
                     <version>${{revision}}</version>\n\
                     <properties><revision>{revision}</revision></properties>\n\
                     <dependencies>\n{}</dependencies>\n<repositories>\n{repo}</repositories>\n\
                     <profiles><profile><id>ci</id>{profile}</profile></profiles>\n</project>\n",
                    dep("org.slf4j", "slf4j-api", Some("${project.version}")),
                ),
            );
            p
        };
        // A profile that redefines what the project version is spelled
        // through moves the pin.
        let out = run(&project(
            &pin,
            "<properties><revision>1.7.36</revision></properties>",
        ))
        .await;
        assert_withheld(&out, UnattestedKind::MavenProfileUnpatched, &[], "");
        // One that keeps it does not.
        let out = run(&project(
            &pin,
            &format!("<properties><revision>{pin}</revision></properties>"),
        ))
        .await;
        assert!(attests(&out, FX_PURL), "{:?}", out.unattested);
        // A Socket version only `-Drevision=` supplies is no pom.xml ref.
        let p = project("1.7.36", "");
        p.write(".mvn/maven.config", format!("-Drevision={pin}\n"));
        let out = run(&p).await;
        assert!(!attests(&out, FX_PURL), "{:?}", out.refs);
        assert!(
            out.diagnostics.iter().any(
                |d| d.code == DIAG_REF_UNATTRIBUTABLE && d.detail.contains(".mvn/maven.config")
            ),
            "{:?}",
            out.diagnostics
        );
    }

    /// A property defined twice is Maven's LAST
    /// definition; a profile declaration's coordinates read its own
    /// profile's `<properties>` as its version does; a profile is named by
    /// its own `<id>`, not one nested in it.
    #[tokio::test]
    async fn duplicate_properties_profile_coordinates_and_profile_ids() {
        let pin = suffixed(UUID_A);
        let p = property_project(
            &format!("<slf4j.version>{pin}</slf4j.version><slf4j.version>1.7.36</slf4j.version>"),
            &direct_decl("${slf4j.version}"),
            &[],
        );
        let out = run(&p).await;
        assert!(!attests(&out, FX_PURL), "{:?}", out.refs);

        let p = property_project(
            "<g>org.other</g>",
            &direct_decl(&pin),
            &[
                "<properties><g>org.slf4j</g></properties>\n<dependencies>\n\
               <dependency><groupId>${g}</groupId><artifactId>slf4j-api</artifactId>\
               <version>1.7.30</version></dependency>\n</dependencies>\n",
            ],
        );
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(!attests(&out, FX_PURL), "{:?}", out.unattested);

        let repo = hosted_repo_a();
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<properties><v>{pin}</v></properties>\n{}<repositories>\n{repo}</repositories>\n\
                 <profiles><profile><repositories><repository><id>mirror</id>\
                 <url>https://example.test/m2</url></repository></repositories>\
                 <id>ci</id><properties><v>1.7.30</v></properties></profile></profiles>\n",
                direct_decl("${v}"),
            )),
        );
        let out = run(&p).await;
        assert_eq!(out.unattested.len(), 1, "{:?}", out.unattested);
        let detail = &out.unattested[0].detail;
        assert!(
            detail.contains("profile ci") && !detail.contains("mirror"),
            "{detail}"
        );
    }

    /// A profile property written with attributes (`combine.self`) or
    /// whitespace in its tag is still a definition Maven reads.
    #[tokio::test]
    async fn profile_properties_with_attributes_are_read() {
        let pin = suffixed(UUID_A);
        for profile in [
            "<properties><slf4j.version combine.self=\"override\">1.7.36</slf4j.version></properties>",
            "<properties><slf4j.version >1.7.36</slf4j.version ></properties>",
            "<properties>\n<slf4j.version\n>1.7.36</slf4j.version></properties>",
        ] {
            let p = property_project(
                &format!("<slf4j.version a=\"b\">{pin}</slf4j.version>"),
                &direct_decl("${slf4j.version}"),
                &[profile],
            );
            let out = run(&p).await;
            assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
            assert!(!attests(&out, FX_PURL), "{profile}: {:?}", out.unattested);
        }
    }

    /// A nested `${…}` in a profile's value reads that profile's own
    /// properties first, as Maven merges the whole profile before it
    /// interpolates: a profile that keeps the pin through its own
    /// property does not withhold it.
    #[tokio::test]
    async fn profile_values_resolve_through_their_own_profile() {
        let pin = suffixed(UUID_A);
        let p = property_project(
            &format!("<slf4j.version>{pin}</slf4j.version><w>1.7.36</w>"),
            &direct_decl("${slf4j.version}"),
            &[&format!(
                "<properties><slf4j.version>${{w}}</slf4j.version><w>{pin}</w></properties>"
            )],
        );
        let out = run(&p).await;
        assert!(attests(&out, FX_PURL), "{:?}", out.unattested);
    }

    /// A profile `<properties>` this reader cannot parse withholds a
    /// `${property}` pin (fail closed) instead of failing the whole pom; a
    /// literal pin, which no property moves, is still attested.
    #[tokio::test]
    async fn unreadable_profile_properties_withhold_only_property_pins() {
        let pin = suffixed(UUID_A);
        let broken = "<properties><slf4j.version>1.7.36</properties>";
        let p = property_project(
            &format!("<slf4j.version>{pin}</slf4j.version>"),
            &direct_decl("${slf4j.version}"),
            &[broken],
        );
        let out = run(&p).await;
        assert_withheld(&out, UnattestedKind::MavenProfileUnpatched, &[], "");
        let p = property_project("", &direct_decl(&pin), &[broken]);
        let out = run(&p).await;
        assert!(
            attests(&out, FX_PURL),
            "{:?} {:?}",
            out.unattested,
            out.diagnostics
        );
    }

    /// Profiles that each keep the pin, however many and however deep the
    /// chain they spell it through, never withhold it: every combination
    /// is checked, not a capped cross product.
    #[tokio::test]
    async fn many_profiles_that_keep_the_pin_are_attested() {
        let pin = suffixed(UUID_A);
        // `<p0>${p1}</p0>` ... `<p4>{pin}</p4>`.
        let chain: String = (0..5)
            .map(|i| match i {
                4 => format!("<p4>{pin}</p4>"),
                i => format!("<p{i}>${{p{}}}</p{i}>", i + 1),
            })
            .collect();
        let profile = format!("<properties>{chain}</properties>");
        let profiles = [profile.as_str(); 5];
        let p = property_project(&chain, &direct_decl("${p0}"), &profiles);
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(attests(&out, FX_PURL), "{:?}", out.unattested);
    }

    /// The withheld statement names the profiles that move the pin and
    /// the version they move it to.
    #[tokio::test]
    async fn profile_property_detail_names_the_profile_and_version() {
        let pin = suffixed(UUID_A);
        let p = property_project(
            &format!("<slf4j.version>{pin}</slf4j.version>"),
            &direct_decl("${slf4j.version}"),
            &[
                "<properties><x>1</x></properties>",
                "<properties><slf4j.version>1.7.30</slf4j.version></properties>",
            ],
        );
        let out = run(&p).await;
        assert_eq!(out.unattested.len(), 1, "{:?}", out.unattested);
        let detail = &out.unattested[0].detail;
        assert!(
            detail.contains("profile p1") && detail.contains("1.7.30") && !detail.contains("p0"),
            "{detail}"
        );
    }

    /// A `-D` property `.mvn/maven.config` alone
    /// defines AT the vendored version is the pin, not an override.
    #[tokio::test]
    async fn vendored_version_from_maven_config_at_the_pin_is_attested() {
        let p = vendored_project_with(|wired| {
            let spelled = wired.replacen(
                "<version>1.10.0</version>",
                "<version>${commons.version}</version>",
                1,
            );
            assert_ne!(spelled, wired);
            spelled
        });
        p.write(".mvn/maven.config", "-Dcommons.version=1.10.0\n");
        let out = run(&p).await;
        assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);
        p.write(".mvn/maven.config", "-Dcommons.version=1.9\n");
        let out = run(&p).await;
        let kinds: Vec<_> = out.unattested.iter().map(|u| u.kind).collect();
        assert_eq!(kinds, [UnattestedKind::MavenConfigOverride]);
        assert!(
            out.unattested[0].detail.ends_with("makes it resolve 1.9"),
            "{}",
            out.unattested[0].detail
        );
    }

    /// A profile `<dependencyManagement>` entry
    /// for a classifier copy that sets no `<version>` (scope, exclusions)
    /// overrides no version: the live managed pin still governs.
    #[tokio::test]
    async fn a_versionless_profile_management_entry_overrides_nothing() {
        let pin = suffixed(UUID_A);
        let tests = |v: Option<&str>| {
            decl(
                "org.slf4j",
                "slf4j-api",
                v,
                "<classifier>tests</classifier><scope>test</scope>",
            )
        };
        let p = Project::new();
        p.write(
            "pom.xml",
            pom(&format!(
                "<dependencyManagement>\n<dependencies>\n{}</dependencies>\n</dependencyManagement>\n\
                 <dependencies>\n{}{}</dependencies>\n\
                 <profiles><profile><id>p</id><dependencyManagement><dependencies>\n{}\
                 </dependencies></dependencyManagement></profile></profiles>\n\
                 <repositories>\n{}</repositories>\n",
                tests(Some(&pin)),
                dep("org.slf4j", "slf4j-api", Some(&pin)),
                tests(None),
                tests(None),
                hosted_repo_a(),
            )),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(FX_PURL, UUID_A, WiringMode::Hosted)]);
        assert!(out.unattested.is_empty(), "{:?}", out.unattested);
    }

    #[tokio::test]
    async fn vendored_url_spellings() {
        for spelled in [
            format!("file:${{project.basedir}}/.socket/vendor/maven/{UUID_A}"),
            format!("file://${{basedir}}/.socket/vendor/maven/{UUID_A}/"),
            format!("file://${{project.basedir}}/./.socket/vendor/maven/{UUID_A}"),
        ] {
            let p = vendored_project(UUID_A);
            let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
            p.write(
                "pom.xml",
                text.replace(
                    &format!("file://${{project.basedir}}/.socket/vendor/maven/{UUID_A}"),
                    &spelled,
                ),
            );
            let out = run(&p).await;
            assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
        }
    }

    #[tokio::test]
    async fn vendored_url_outside_the_project_or_traversing_is_invalid() {
        for spelled in [
            format!("file:///home/ci/.socket/vendor/maven/{UUID_A}"),
            format!("file://${{project.basedir}}/../.socket/vendor/maven/{UUID_A}"),
            format!("file://${{project.basedir}}/.socket/vendor/maven/{UUID_A}/../../../../etc"),
            format!("file://${{project.basedir}}/.socket/vendor/npm/{UUID_A}"),
            format!("file://${{project.basedir}}/.socket/vendor/maven/{UUID_B}"),
        ] {
            let p = vendored_project(UUID_A);
            let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
            p.write(
                "pom.xml",
                text.replace(
                    &format!("file://${{project.basedir}}/.socket/vendor/maven/{UUID_A}"),
                    &spelled,
                ),
            );
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{spelled}");
        }
    }

    #[tokio::test]
    async fn vendored_repository_without_exactly_one_jar_is_unattributable() {
        // Artifact dir gone.
        let p = vendored_project(UUID_A);
        std::fs::remove_dir_all(p.root().join(format!(".socket/vendor/maven/{UUID_A}")))
            .expect("rm uuid dir");
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);

        // Two jars under one uuid dir.
        let p = vendored_project(UUID_A);
        p.write(
            &format!(".socket/vendor/maven/{UUID_A}/org/other/other/2.0/other-2.0.jar"),
            b"PK",
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
    }

    #[tokio::test]
    async fn vendored_ga_pinned_to_another_version_is_invalid() {
        let p = vendored_project(UUID_A);
        let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
        p.write(
            "pom.xml",
            text.replace("<version>1.10.0</version>", "<version>1.11.0</version>"),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);

        // Transitive (no declaration) and property-managed versions attest.
        let p = vendored_project(UUID_A);
        let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
        p.write(
            "pom.xml",
            text.replace(
                "<version>1.10.0</version>",
                "<version>${parent.managed}</version>",
            ),
        );
        let out = run(&p).await;
        assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);

        // #683: a declaration whose groupId is a property this pom does not
        // define may be the GA. At the vendored version it consumes the
        // vendored jar; at another version it may not.
        for (version, attested) in [("1.10.0", true), ("1.11.0", false)] {
            let p = vendored_project(UUID_A);
            let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
            p.write(
                "pom.xml",
                text.replace(
                    "<groupId>org.apache.commons</groupId>",
                    "<groupId>${parent.g}</groupId>",
                )
                .replace(
                    "<version>1.10.0</version>",
                    &format!("<version>{version}</version>"),
                ),
            );
            let out = run(&p).await;
            if attested {
                assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
            } else {
                assert_refs(&out, &[]);
                assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{version}");
            }
        }
    }

    /// REGRESSION: the vendored repository is `checksumPolicy=fail`, so the
    /// jar's `.sha1` sidecar is part of the wiring. With it stale or gone,
    /// real Maven (3.6.3 → 4.0.0-rc-7, `e2e_vendor_maven_build`) rejects the
    /// file:// copy and silently resolves Central's pristine jar — while the
    /// committed members still hash-verify, so the ref must not attest a
    /// build that no longer consumes the patch.
    #[tokio::test]
    async fn vendored_jar_sidecar_must_match_the_jar() {
        let sidecar = format!("{}.sha1", v_jar_rel(UUID_A));
        for (label, content) in [
            ("stale", Some("0".repeat(40))),
            ("empty", Some(String::new())),
            (
                "other file's",
                Some(format!("{}  other.jar", "1".repeat(40))),
            ),
            ("missing", None),
        ] {
            let p = vendored_project(UUID_A);
            match content {
                Some(text) => {
                    p.write(&sidecar, text);
                }
                None => std::fs::remove_file(p.root().join(&sidecar)).expect("rm sidecar"),
            }
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{label}");
            // Still recognized: a ledger claim for the uuid is dead, not
            // re-derived from the pom text (rule 11).
            assert!(out.recognizes(UUID_A, WiringMode::Vendored), "{label}");
        }
        // The spellings maven-resolver accepts: uppercase hex, `sha1sum`'s
        // `<hex>  <file>` line, surrounding whitespace / a trailing newline.
        for spelled in [
            v_jar_sha1().to_ascii_uppercase(),
            format!("{}  commons-text-1.10.0.jar\n", v_jar_sha1()),
            format!("\n  {}\r\n", v_jar_sha1()),
        ] {
            let p = vendored_project(UUID_A);
            p.write(&sidecar, &spelled);
            let out = run(&p).await;
            assert_refs(&out, &[(V_PURL, UUID_A, WiringMode::Vendored)]);
        }
    }

    #[tokio::test]
    async fn vendored_id_must_match_the_url() {
        let p = vendored_project(UUID_A);
        let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
        p.write(
            "pom.xml",
            text.replace(
                &format!("<id>socket-patch-vendor-{UUID_A}</id>"),
                "<id>local</id>",
            ),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
    }

    #[tokio::test]
    async fn hosted_and_vendored_side_by_side_through_the_orchestrator() {
        let p = vendored_project(UUID_A);
        let text = std::fs::read_to_string(p.root().join("pom.xml")).expect("pom");
        let hosted = format!(
            "{}{}",
            dep("org.slf4j", "slf4j-api", Some(&suffixed(UUID_B))),
            "  </dependencies>"
        );
        let text = text.replacen("  </dependencies>", &hosted, 1).replacen(
            "  </repositories>",
            &format!(
                "{}  </repositories>",
                hosted_repo(&format!("socket-patch-{UUID_B}"), &registry_url(UUID_B))
            ),
            1,
        );
        p.write("pom.xml", text);
        let out = p.discover().await;
        assert_refs(
            &out,
            &[
                (V_PURL, UUID_A, WiringMode::Vendored),
                (FX_PURL, UUID_B, WiringMode::Hosted),
            ],
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }
}
