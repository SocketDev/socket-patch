//! vlt: the root `vlt-lock.json` (lockfileVersion absent, `0` or `1`; legacy
//! `·` and tilde `~` DepIDs alike), read through the lock inventory's entry
//! model ([`vlt_lock_model`]).
//!
//! ## Shapes recognized
//!
//! | shape | written by | recognized node | ref |
//! |---|---|---|---|
//! | hosted | `patch::redirect::vlt` (`scan --mode hosted`, the Socket backend twin) | a registry node (any segment) whose slot [3] is a Socket-hosted `/patch/npm/…` URL whose leaf is `<bare>-<version>.tgz` of the DepID's `name@version` and whose embedded `<name>/<version>` (when the URL has them) is that `name@version`, slot [1] == name, slot [2] a `sha512-` SRI | `Hosted { purl, uuid, integrity: slot [2] }` |
//! | vendored | `vendor::vlt_lock` (`vendor`, `scan --mode vendored`) | a `file` node whose decoded path is `.socket/vendor/npm/<uuid>/[@s/]<bare>-<version>/node_modules/[@s/]<bare>`, slot [1] == name, slot [3] (when a string) == the path | `Vendored { purl, uuid, path }` |
//! | vendored (read-only) | a user's `vlt install` of an npm-flavor artifact | a `file` node whose decoded path is `.socket/vendor/npm/<uuid>/[@s/]<bare>-<version>.tgz`, same slot rules | `Vendored { purl, uuid, path }` |
//!
//! Anything else is not a ref: git, remote and workspace nodes, a registry
//! node on any other host (a look-alike host or an uppercase uuid
//! included), and a Socket-shaped node whose name, version, path or
//! integrity disagree, which is diagnosed ([`DIAG_REF_INVALID`]).
//!
//! The version comes from the DepID for a hosted node and from the path's
//! `<bare>-<version>` leaf for a vendored one (a committed `file` node
//! carries no version). A vendored ref carries no lock integrity (slot [2]
//! is `null`): the committed directory is hashed, with the vlt manifest
//! exemption for its `package.json`.
//!
//! ## Integrity (`integrity_required`)
//!
//! The hosted rewriter refuses a dependency without a sha512
//! (`redirect_vlt_missing_sha512`) and always writes the patched artifact's
//! sha512 into slot [2], so a hosted node with a missing or non-sha512
//! slot [2] is not Socket-written and is no ref at all.
//!
//! ## One lock, several instances
//!
//! vlt keeps one node per instance: peer and modifier variants of one
//! `name@version` share the purl, and the hosted rewriter rewrites every
//! default-registry instance. An instance of the same `name@version` that
//! still resolves from a registry (a named alias or scoped registry the
//! rewriter skips with `redirect_vlt_custom_registry_skipped`) installs the
//! unpatched package for its dependents, and a Socket-shaped instance that
//! is diagnosed ([`DIAG_REF_INVALID`]) installs bytes no ref vouches for:
//!
//! * a hosted ref beside it keeps no lock pin, so the not-installed
//!   lockfile basis never attests it (every installed copy must verify
//!   instead);
//! * a vendored ref beside it is diagnosed ([`DIAG_REF_UNATTRIBUTABLE`])
//!   and not emitted, since only the committed directory would be hashed.
//!
//! A git, remote or user `file:` node whose slot [1] names the package
//! counts the same way (no writer rewires it, and its id records no
//! version), unless a remote tarball's leaf names another version.
//!
//! Every other registry instance is evidence against another lock's wiring
//! of the same package ([`Discovery::resolved_elsewhere`]).
//!
//! ## Locks a vlt release discards
//!
//! A lock with no `lockfileVersion`, a pre-v1 lock with `··` or
//! scalar-registry URL ids and no vlt.json `modifiers`, or a lock with a
//! scalar `registry` (outside a v1 lock that also has `registries.npm`) is
//! re-resolved by some vlt releases, which then install the registry bytes
//! (the hosted rewriter's [`DISCARDING_LOCK_CODES`], which in-run VEX
//! withholds too). Its hosted refs keep no lock pin, so only an installed
//! tree attests them, and one [`DIAG_REF_UNATTRIBUTABLE`] names them.
//!
//! [`DISCARDING_LOCK_CODES`]: crate::patch::redirect::vlt::DISCARDING_LOCK_CODES
//!
//! ## Parsing
//!
//! A BOM-prefixed (never stripped), unparseable, non-object or
//! unknown-`lockfileVersion` lock is not read (a BOM or an unknown version
//! is one vlt cannot read either): [`DIAG_LOCKFILE_UNPARSEABLE`], no refs,
//! and whatever it mentions is recognized as unwired (rule 11). The canonical
//! one-entry-per-line layout is not required here (the writers check it).
//!
//! Non-goals: nested `*/vlt-lock.json` (a separate project with its own root), the
//! hidden `node_modules/.vlt-lock.json` (install state, not wiring) and
//! `vlt.json` as wiring (it is read only for its `modifiers`, above).

use std::collections::{BTreeSet, HashMap};

use super::{
    npm_purl, vendor_ref, DiscoverCtx, Discovery, PatchedRef, DIAG_LOCKFILE_UNPARSEABLE,
    DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE,
};
use crate::constants::npm_family::{VLT_CONFIG, VLT_LOCK};
use crate::patch::redirect::hosted_url_names;
use crate::patch::redirect::vlt::{
    discarding_lock_codes, discarding_lock_detail, is_legacy_default,
};
use crate::utils::digest::is_sri_pin;
use crate::vendor::lock_inventory::vlt::{vlt_lock_model, VltLockNode};
use crate::vendor::lock_inventory::LockIntegrity;
use crate::vendor::vlt_bundled::store_bundled_copies;
use crate::vendor::vlt_lock_text::{
    outside_registry_version, parse_vendored_path, DepIdKind, OutsideVersion,
};

pub(crate) async fn extract(ctx: &DiscoverCtx<'_>, out: &mut Discovery) {
    let Some(text) = ctx.read_text(VLT_LOCK, out).await else {
        return;
    };
    let lock = match vlt_lock_model(&text) {
        Ok(lock) => lock,
        Err(why) => {
            out.diag(
                DIAG_LOCKFILE_UNPARSEABLE,
                VLT_LOCK,
                format!("{VLT_LOCK} {why}, so nothing in it is wired"),
            );
            return;
        }
    };
    // `vlt.json` is never wiring; read only for its `modifiers`.
    let vlt_config = ctx.read_text(VLT_CONFIG, out).await;
    let options = lock.options.as_ref();
    let legacy_default = lock.version != Some(1)
        && lock
            .nodes
            .iter()
            .any(|n| is_legacy_default(&n.dep_id, options));
    let discards =
        discarding_lock_codes(lock.version, options, legacy_default, vlt_config.as_deref());
    let mut discarded_pins: BTreeSet<&str> = BTreeSet::new();
    let classified: Vec<Classified> = lock.nodes.iter().map(|n| classify(ctx, n)).collect();
    let unattested: BTreeSet<&str> = classified
        .iter()
        .filter_map(|c| match c {
            Classified::Registry(purl)
            | Classified::Invalid {
                purl: Some(purl), ..
            } => Some(purl.as_str()),
            _ => None,
        })
        .collect();
    // Only locks with a patch need this index. Keep the first position
    // for each key so diagnostics still name the earliest conflicting node.
    let mut first = HashMap::new();
    if classified
        .iter()
        .any(|c| matches!(c, Classified::Hosted { .. } | Classified::Vendored { .. }))
    {
        for (i, node) in lock.nodes.iter().enumerate() {
            if let Some(version) = outside_registry_version(&node.dep_id, &node.name) {
                first.entry((node.name.as_str(), version)).or_insert(i);
            }
        }
    }
    let outside = |name: &str, version: &str| {
        [OutsideVersion::Any, OutsideVersion::Exact(version)]
            .into_iter()
            .filter_map(|v| first.get(&(name, v)))
            .min()
            .map(|&i| lock.nodes[i].key.as_str())
    };
    for (node, found) in lock.nodes.iter().zip(&classified) {
        let outside_source = match found {
            Classified::Hosted { .. } => node
                .dep_id
                .registry_identity()
                .and_then(|(name, version)| outside(name, version)),
            Classified::Vendored { path, .. } => {
                parse_vendored_path(path, &node.name).and_then(|p| outside(&p.name, &p.version))
            }
            _ => None,
        };
        match found {
            Classified::Registry(purl) => out.resolved_elsewhere(VLT_LOCK, Some(purl.clone())),
            Classified::Hosted {
                purl,
                uuid,
                url,
                integrity,
            } => {
                if !discards.is_empty() {
                    discarded_pins.insert(purl.as_str());
                }
                let pin = (discards.is_empty()
                    && !unattested.contains(purl.as_str())
                    && outside_source.is_none())
                .then(|| LockIntegrity::Sri(integrity.clone()));
                out.push(PatchedRef::hosted(
                    purl.clone(),
                    uuid.clone(),
                    VLT_LOCK,
                    Some(url),
                    pin,
                    true,
                ));
            }
            Classified::Vendored { purl, path } if unattested.contains(purl.as_str()) => {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    VLT_LOCK,
                    format!(
                        "{VLT_LOCK}: {}: {purl} is wired to {path}, but the lock also installs \
                         the same version for other dependents from a node this patch does not \
                         wire (a registry resolution or a diagnosed Socket-shaped node), so the \
                         vendored patch is not attested; `socket-patch scan --mode hosted` \
                         pins every default-registry instance, otherwise remove the \
                         dependents that resolve the other instance",
                        node.key
                    ),
                );
            }
            Classified::Vendored { purl, path } if outside_source.is_some() => {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    VLT_LOCK,
                    format!(
                        "{VLT_LOCK}: {}: {purl} is wired to {path}, but {} also installs the \
                         package from outside the registry, and vlt records no version for it, \
                         so the vendored patch is not attested; remove the dependents that \
                         resolve that node",
                        node.key,
                        outside_source.unwrap_or_default()
                    ),
                );
            }
            Classified::Vendored { purl, path } => {
                if let Some(vref) = vendor_ref(path) {
                    out.push(PatchedRef::vendored(purl.clone(), &vref, VLT_LOCK, None));
                }
            }
            Classified::Invalid { why, .. } => {
                out.diag(DIAG_REF_INVALID, VLT_LOCK, format!("{VLT_LOCK}: {why}"));
            }
            Classified::Other => {}
        }
    }
    contest_bundled_copies(ctx, &lock.nodes, out).await;
    if !discarded_pins.is_empty() {
        let why: Vec<&str> = discards
            .iter()
            .copied()
            .map(discarding_lock_detail)
            .collect();
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            VLT_LOCK,
            format!(
                "{VLT_LOCK}: a vlt release may discard its hosted pins of {} ({}), so they are \
                 not attested from the lock alone, only from an installed tree whose every copy \
                 verifies",
                discarded_pins.into_iter().collect::<Vec<_>>().join(", "),
                why.join("; ")
            ),
        );
    }
}

// ── bundled copies ───────────────────────────────────────────────────────

/// Withdraw every ref whose `name@version` vlt ALSO installs as a bundled
/// copy (#471). vlt unpacks a `bundleDependencies` entry from the parent's
/// tarball into the parent's own store entry
/// (`node_modules/.vlt/<parent id>/node_modules/<parent>/node_modules/
/// <name>`) and records no lock node for it, so no hosted or vendored
/// rewire reaches it and it stays unpatched beside the wired instance. Only
/// the installed store shows it: the lock carries neither the copy nor the
/// parent's `bundleDependencies`. A dependency vlt links is a SYMLINK
/// beside the package (`.vlt/<id>/node_modules/<dep>`), never a real
/// directory inside it, so every real package directory under the
/// package's own `node_modules` is a bundled copy. Each copy also counts as
/// resolved elsewhere (another lock's wiring of the same version is
/// contested, as for npm's `inBundle` copies).
async fn contest_bundled_copies(ctx: &DiscoverCtx<'_>, nodes: &[VltLockNode], out: &mut Discovery) {
    // The store is an installed tree: only a disk has one.
    let Some(root) = ctx.disk_root() else {
        return;
    };
    // Collected first: a closure-mapped iterator held across the walk's
    // awaits would keep the future from being `Send` (the in-memory engine
    // awaits discovery).
    let pairs: Vec<(&str, &str)> = nodes
        .iter()
        .map(|n| (n.key.as_str(), n.name.as_str()))
        .collect();
    let copies = store_bundled_copies(root, pairs).await;
    out.vlt_bundled_copies = Some(copies.clone());
    if copies.is_empty() {
        return;
    }
    let refs = std::mem::take(&mut out.refs);
    for r in refs {
        let copy = (r.source_file == std::path::Path::new(VLT_LOCK))
            .then(|| copies.get(&r.purl))
            .flatten();
        let Some(location) = copy else {
            out.refs.push(r);
            continue;
        };
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            VLT_LOCK,
            format!(
                "{VLT_LOCK}: {} is wired to a Socket patch but vlt also installs a bundled \
                 copy of it at {location:?} (vlt unpacks bundled dependencies from the parent \
                 package's tarball and records no lock node for them, so no rewire reaches it \
                 and that copy stays unpatched); the patch is not attested while the build \
                 ships unpatched bytes of this version",
                r.purl,
            ),
        );
        out.shadow(r);
    }
    for purl in copies.into_keys() {
        out.resolved_elsewhere(VLT_LOCK, Some(purl));
    }
}

/// What one node is, before the lock-wide instance rule applies.
enum Classified {
    /// A registry instance not wired to a Socket patch.
    Registry(String),
    Hosted {
        purl: String,
        uuid: String,
        url: String,
        integrity: String,
    },
    Vendored {
        purl: String,
        path: String,
    },
    /// Socket-shaped, but not what a Socket writer produces; `purl` is the
    /// instance's identity when its coordinates parse.
    Invalid {
        why: String,
        purl: Option<String>,
    },
    /// Git, remote, workspace and non-Socket file nodes.
    Other,
}

fn classify(ctx: &DiscoverCtx<'_>, node: &VltLockNode) -> Classified {
    match node.dep_id.kind {
        DepIdKind::Registry => classify_registry(ctx, node),
        DepIdKind::File => classify_file(node),
        DepIdKind::Git | DepIdKind::Remote | DepIdKind::Workspace => Classified::Other,
    }
}

fn classify_registry(ctx: &DiscoverCtx<'_>, node: &VltLockNode) -> Classified {
    let key = &node.key;
    let Some((name, version)) = node.dep_id.registry_identity() else {
        return Classified::Other;
    };
    let hosted = node
        .location
        .as_deref()
        .and_then(|url| ctx.hosted_patch(url).map(|patch| (url, patch)));
    let Some((url, patch)) = hosted else {
        return match npm_purl(name, version) {
            Some(purl) if node.name == name => Classified::Registry(purl),
            _ => Classified::Other,
        };
    };
    let invalid = |why: String| Classified::Invalid {
        why,
        purl: npm_purl(name, version),
    };
    if node.name != name {
        return invalid(format!(
            "{key}: names {:?} in slot [1] but its DepID is {name}@{version}; it is ignored",
            node.name
        ));
    }
    if !hosted_url_names(url, name, version)
        || !patch
            .served_path()
            .is_some_and(|segments| embedded_identity_agrees(&segments, name, version))
    {
        return invalid(format!(
            "{key}: {url:?} is not an artifact of {name}@{version} (its leaf must be the \
             package's own <name>-<version>.tgz and its path must embed that name and \
             version, if any); it is ignored"
        ));
    }
    let Some(integrity) = node
        .integrity
        .as_deref()
        .filter(|sri| sri.starts_with("sha512-") && is_sri_pin(sri))
    else {
        return invalid(format!(
            "{key}: is wired to {url:?} without the sha512 the hosted rewriter always writes; \
             it is ignored"
        ));
    };
    let Some(purl) = npm_purl(name, version) else {
        return invalid(format!(
            "{key}: Socket-wired node {name:?}@{version:?} has unsafe coordinates"
        ));
    };
    Classified::Hosted {
        purl,
        uuid: patch.uuid,
        url: url.to_string(),
        integrity: integrity.to_string(),
    }
}

/// Whether the Socket artifact path `url` (`/patch/npm/<name>/<version>/
/// <token>/<uuid>/<leaf>`, the name spelled over one or more segments,
/// each percent-decoded) embeds `name@version`. The token-only
/// `/patch/npm/<token>/<uuid>/<leaf>` shape embeds neither and agrees; any
/// other path does not. The path is the one the patch server serves, read
/// below a patch mirror's base or a deployment's path prefix
/// ([`DiscoverCtx::hosted_patch`]).
fn embedded_identity_agrees(segments: &[String], name: &str, version: &str) -> bool {
    let [root, ecosystem, rest @ ..] = segments else {
        return false;
    };
    if root != "patch" || ecosystem != "npm" {
        return false;
    }
    match rest {
        [_, _, _] => true,
        [embedded_name @ .., release, _, _, _] if !embedded_name.is_empty() => {
            release == version && embedded_name.join("/") == name
        }
        _ => false,
    }
}

fn classify_file(node: &VltLockNode) -> Classified {
    let key = &node.key;
    let path = node.dep_id.first.as_str();
    if !path.starts_with(".socket/vendor/") {
        return Classified::Other;
    }
    let Some(vendored) = parse_vendored_path(path, &node.name) else {
        return Classified::Invalid {
            why: format!(
                "{key}: {path:?} is not a vendored vlt artifact of {:?} (.socket/vendor/npm/\
                 <uuid>/<name>-<version>/node_modules/<name>); it is ignored",
                node.name
            ),
            purl: None,
        };
    };
    let purl = npm_purl(&vendored.name, &vendored.version);
    if node.location.as_deref().is_some_and(|slot| slot != path) {
        return Classified::Invalid {
            why: format!(
                "{key}: records location {:?} for the vendored path {path:?}; it is ignored",
                node.location.as_deref().unwrap_or_default()
            ),
            purl,
        };
    }
    let Some(purl) = purl else {
        return Classified::Invalid {
            why: format!(
                "{key}: vendored node {:?}@{:?} has unsafe coordinates",
                vendored.name, vendored.version
            ),
            purl: None,
        };
    };
    if vendor_ref(path).is_none() {
        return Classified::Invalid {
            why: format!("{key}: {path:?} is not a safe vendored path"),
            purl: Some(purl),
        };
    }
    Classified::Vendored {
        purl,
        path: path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{testing::*, *};

    const SRI: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    const UPSTREAM: &str = "sha512-UPSTREAMupstreamUPSTREAMupstream==";
    /// The patch uuid the `redirect/npm/vlt` fixtures wire.
    const FIXTURE_UUID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    /// The uuid the `vendor/npm/vlt` fixtures and `vendored-entry` wire.
    const VENDOR_UUID: &str = "11111111-2222-4333-8444-555555555555";
    const PURL: &str = "pkg:npm/left-pad@1.3.0";

    fn lock(version: Option<u64>, nodes: &[String]) -> String {
        let version = version
            .map(|v| format!("  \"lockfileVersion\": {v},\n"))
            .unwrap_or_default();
        format!(
            "{{\n{version}  \"options\": {{}},\n  \"nodes\": {{\n{}\n  }},\n  \"edges\": {{}}\n}}\n",
            nodes
                .iter()
                .map(|n| format!("    {n}"))
                .collect::<Vec<_>>()
                .join(",\n")
        )
    }

    fn node(id: &str, name: &str, sri: Option<&str>, location: Option<&str>) -> String {
        let q = |v: Option<&str>| v.map_or("null".to_string(), |s| format!("{s:?}"));
        format!("{id:?}: [0,{name:?},{},{}]", q(sri), q(location))
    }

    fn url(uuid: &str, leaf: &str) -> String {
        hosted_url("npm", "left-pad", "1.3.0", uuid, leaf)
    }

    fn dir_path(uuid: &str) -> String {
        format!(".socket/vendor/npm/{uuid}/left-pad-1.3.0/node_modules/left-pad")
    }

    fn file_id(path: &str) -> String {
        format!("file~{}", path.replace('_', "__").replace('/', "+"))
    }

    async fn discover(text: &str) -> Discovery {
        let p = Project::new();
        p.write("vlt-lock.json", text);
        p.run(|c, o| Box::pin(super::extract(c, o))).await
    }

    #[tokio::test]
    async fn hosted_nodes_of_every_era_are_refs_with_their_sha512() {
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        for (version, id) in [
            (Some(1), "~npm~left-pad@1.3.0"),
            (Some(1), "~npm~left-pad@1.3.0~peer.0df72515a50372ba"),
            (Some(0), "·npm·left-pad@1.3.0"),
            (Some(1), "~acme~left-pad@1.3.0"),
        ] {
            let out = discover(&lock(
                version,
                &[node(id, "left-pad", Some(SRI), Some(&hosted))],
            ))
            .await;
            assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
            let r = &out.refs[0];
            assert_eq!(
                r.locked_integrity,
                Some(LockIntegrity::Sri(SRI.into())),
                "{id}"
            );
            assert!(r.integrity_required && r.lockfile_basis_ok(), "{id}");
            assert_eq!(r.url.as_deref(), Some(hosted.as_str()));
            assert!(out.diagnostics.is_empty(), "{id}: {:?}", out.diagnostics);
        }
    }

    /// A pin a mirror run wrote sits under the mirror's base
    /// (`<base>/patch/npm/<name>/<version>/…`): the name and version it
    /// embeds are read below the base, so the node is the hosted ref it is.
    /// Without the mirror configured the same url is on no patch host.
    #[tokio::test]
    async fn a_pin_under_a_patch_mirror_base_is_a_hosted_ref() {
        let base = "http://127.0.0.1:8081/artifactory/socket-patch";
        let mirrored = url(UUID_A, "left-pad-1.3.0.tgz").replace("https://patch.socket.dev", base);
        let text = lock(
            Some(1),
            &[node(
                "~npm~left-pad@1.3.0",
                "left-pad",
                Some(SRI),
                Some(&mirrored),
            )],
        );
        let p = Project::new().with_origin(&crate::origin::mirror_entry(base));
        p.write("vlt-lock.json", &text);
        let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
        assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);

        // The name or version the mirrored path embeds must still agree.
        let other = mirrored.replace("/left-pad/1.3.0/", "/left-pad/1.2.0/");
        let text = lock(
            Some(1),
            &[node(
                "~npm~left-pad@1.3.0",
                "left-pad",
                Some(SRI),
                Some(&other),
            )],
        );
        let p = Project::new().with_origin(&crate::origin::mirror_entry(base));
        p.write("vlt-lock.json", &text);
        let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);

        let out = discover(&lock(
            Some(1),
            &[node(
                "~npm~left-pad@1.3.0",
                "left-pad",
                Some(SRI),
                Some(&mirrored),
            )],
        ))
        .await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);
    }

    fn lock_with_options(version: &str, options: &str, nodes: &[String]) -> String {
        format!(
            "{{\n{version}  \"options\": {options},\n  \"nodes\": {{\n    {}\n  }},\n  \
             \"edges\": {{}}\n}}\n",
            nodes.join(",\n    ")
        )
    }

    /// A lock some vlt release discards (the hosted rewriter's
    /// `redirect_vlt_lockfile_version_missing`, `_old_lockfile_ignored` and
    /// `_scalar_registry_ignored`) keeps its hosted refs without the lock
    /// pin, as in-run VEX withholds them, and says why once.
    #[tokio::test]
    async fn hosted_pins_of_a_lock_vlt_may_discard_are_withheld() {
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        let pinned = |id: &str| node(id, "left-pad", Some(SRI), Some(&hosted));
        let scalar = r#"{"registry":"https://registry.npmjs.org/"}"#;
        for (text, vlt_json, why) in [
            (
                lock(None, &[pinned("··left-pad@1.3.0")]),
                None,
                "no lockfileVersion",
            ),
            (
                lock(Some(0), &[pinned("··left-pad@1.3.0")]),
                None,
                "0.0.0-16 … 0.0.0-24",
            ),
            (
                lock(Some(0), &[pinned("··left-pad@1.3.0")]),
                Some("{}"),
                "0.0.0-16 … 0.0.0-24",
            ),
            (
                lock_with_options(
                    "  \"lockfileVersion\": 1,\n",
                    scalar,
                    &[pinned("~https_c++registry.npmjs.org+~left-pad@1.3.0")],
                ),
                None,
                "rc.7 … rc.29",
            ),
            (
                lock_with_options(
                    "  \"lockfileVersion\": 0,\n",
                    r#"{"registry":"https://registry.npmjs.org/","registries":{"npm":"https://registry.npmjs.org/"}}"#,
                    &[pinned("·npm·left-pad@1.3.0")],
                ),
                None,
                "rc.7 … rc.29",
            ),
        ] {
            let p = Project::new();
            p.write("vlt-lock.json", &text);
            if let Some(config) = vlt_json {
                p.write("vlt.json", config);
            }
            let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
            assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
            let r = &out.refs[0];
            assert_eq!(r.locked_integrity, None, "{text}");
            assert!(r.integrity_required && !r.lockfile_basis_ok(), "{text}");
            assert_eq!(out.diagnostics.len(), 1, "{text}: {:?}", out.diagnostics);
            let d = &out.diagnostics[0];
            assert_eq!(d.code, DIAG_REF_UNATTRIBUTABLE, "{text}");
            assert!(
                d.detail.contains(PURL) && d.detail.contains(why),
                "{text}: {}",
                d.detail
            );
        }
    }

    /// The same locks with what makes vlt read them keep the pin: a v0
    /// `··` lock whose vlt.json declares `modifiers`, and a v1 lock whose
    /// scalar `registry` sits beside `registries.npm`.
    #[tokio::test]
    async fn hosted_pins_of_a_lock_vlt_reads_are_kept() {
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        let pinned = |id: &str| node(id, "left-pad", Some(SRI), Some(&hosted));
        for (text, vlt_json) in [
            (
                lock(Some(0), &[pinned("··left-pad@1.3.0")]),
                Some(r#"{"modifiers":{}}"#),
            ),
            (
                lock_with_options(
                    "  \"lockfileVersion\": 1,\n",
                    r#"{"registry":"https://registry.npmjs.org/","registries":{"npm":"https://registry.npmjs.org/"}}"#,
                    &[pinned("~npm~left-pad@1.3.0")],
                ),
                None,
            ),
        ] {
            let p = Project::new();
            p.write("vlt-lock.json", &text);
            if let Some(config) = vlt_json {
                p.write("vlt.json", config);
            }
            let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
            assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
            assert_eq!(
                out.refs[0].locked_integrity,
                Some(LockIntegrity::Sri(SRI.into())),
                "{text}"
            );
            assert!(out.diagnostics.is_empty(), "{text}: {:?}", out.diagnostics);
        }
    }

    #[tokio::test]
    async fn committed_hosted_and_vendored_fixtures_are_refs() {
        let p = Project::new();
        p.copy_fixture("redirect/npm/vlt/basic/expected");
        let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
        assert_refs(&out, &[(PURL, FIXTURE_UUID, WiringMode::Hosted)]);
        assert!(out.elsewhere.iter().any(|e| e.purl == "pkg:npm/ms@2.1.3"));

        let p = Project::new();
        p.copy_fixture("redirect/npm/vlt/scoped-package/expected");
        let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
        assert_refs(
            &out,
            &[(
                "pkg:npm/@a/b@1.0.0",
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                WiringMode::Hosted,
            )],
        );

        for case in ["vendored-entry", "vendored-entry-tgz"] {
            let p = Project::new();
            p.copy_fixture(&format!("redirect/npm/vlt/{case}/input"));
            let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
            assert_refs(&out, &[(PURL, VENDOR_UUID, WiringMode::Vendored)]);
            let want = if case == "vendored-entry" {
                dir_path(VENDOR_UUID)
            } else {
                format!(".socket/vendor/npm/{VENDOR_UUID}/left-pad-1.3.0.tgz")
            };
            assert_eq!(out.refs[0].artifact_rel.as_deref(), Some(want.as_str()));
            assert_eq!(out.refs[0].locked_integrity, None);
        }

        let p = Project::new();
        p.copy_fixture("vendor/npm/vlt/1.2.0/cases/scoped/expected");
        let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
        let vendored: Vec<_> = ref_triples(&out)
            .into_iter()
            .filter(|(_, _, m)| *m == WiringMode::Vendored)
            .collect();
        assert_eq!(vendored.len(), 1, "{:?}", out.refs);
        assert!(vendored[0].0.starts_with("pkg:npm/@"), "{vendored:?}");
    }

    #[tokio::test]
    async fn every_vendored_capture_wires_its_case_purl() {
        let root = fixture_path("vendor/npm/vlt");
        let mut checked = 0;
        for version in ["1.2.0", "1.0.10", "1.0.4", "1.0.0-rc.32", "1.0.0-rc.14"] {
            let cases = root.join(version).join("cases");
            for case in std::fs::read_dir(&cases).unwrap() {
                let dir = case.unwrap().path();
                let meta: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(dir.join("case.json")).unwrap())
                        .unwrap();
                if !meta["refusal"].is_null() {
                    continue;
                }
                let rel = dir
                    .join("expected")
                    .strip_prefix(fixture_path(""))
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let p = Project::new();
                p.copy_fixture(&rel);
                let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
                let purl = meta["purl"].as_str().unwrap();
                let uuid = meta["uuid"].as_str().unwrap();
                assert!(
                    out.wires(purl, uuid, WiringMode::Vendored),
                    "{rel}: {:?} {:?}",
                    out.refs,
                    out.diagnostics
                );
                assert!(out.diagnostics.is_empty(), "{rel}: {:?}", out.diagnostics);
                checked += 1;
            }
        }
        assert!(checked >= 20, "only {checked} vendored captures checked");
    }

    #[tokio::test]
    async fn non_socket_and_mismatched_hosted_nodes_are_never_refs() {
        let id = "~npm~left-pad@1.3.0";
        let good = url(UUID_A, "left-pad-1.3.0.tgz");
        let cases: Vec<(&str, String, bool)> = vec![
            (
                "look-alike host",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&good.replace("patch.socket.dev", "patch.socket.dev.evil.test")),
                ),
                false,
            ),
            (
                "foreign host with a uuid",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&format!(
                        "https://evil.example/patch/npm/{TOKEN}/{UUID_A}/left-pad-1.3.0.tgz"
                    )),
                ),
                false,
            ),
            (
                "uppercase uuid",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&format!(
                        "https://patch.socket.dev/patch/npm/tok/{}/left-pad-1.3.0.tgz",
                        UUID_A.to_uppercase()
                    )),
                ),
                false,
            ),
            (
                "slot [1] names another package",
                node(id, "right-pad", Some(SRI), Some(&good)),
                true,
            ),
            (
                "leaf names another version",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&url(UUID_A, "left-pad-1.4.0.tgz")),
                ),
                true,
            ),
            (
                "leaf names another package",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&url(UUID_A, "right-pad-1.3.0.tgz")),
                ),
                true,
            ),
            (
                "wrong-url-name",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&hosted_url(
                        "npm",
                        "right-pad",
                        "1.3.0",
                        UUID_A,
                        "left-pad-1.3.0.tgz",
                    )),
                ),
                true,
            ),
            (
                "wrong-url-version",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&hosted_url(
                        "npm",
                        "left-pad",
                        "9.9.9",
                        UUID_A,
                        "left-pad-1.3.0.tgz",
                    )),
                ),
                true,
            ),
            (
                "neither the token-only nor the name-embedding path",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&format!(
                        "https://patch.socket.dev/patch/npm/1.3.0/{TOKEN}/{UUID_A}/left-pad-1.3.0.tgz"
                    )),
                ),
                true,
            ),
            (
                "not under /patch/npm/",
                node(
                    id,
                    "left-pad",
                    Some(SRI),
                    Some(&good.replace("/patch/npm/", "/patch/pypi/")),
                ),
                true,
            ),
            (
                "missing sha512",
                node(id, "left-pad", None, Some(&good)),
                true,
            ),
            (
                "sha1 integrity",
                node(
                    id,
                    "left-pad",
                    Some("sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                    Some(&good),
                ),
                true,
            ),
        ];
        for (what, n, diagnosed) in cases {
            let out = discover(&lock(Some(1), &[n])).await;
            assert!(out.refs.is_empty(), "{what}: {:?}", out.refs);
            assert_eq!(
                diag_codes(&out),
                if diagnosed {
                    vec![DIAG_REF_INVALID]
                } else {
                    vec![]
                },
                "{what}: {:?}",
                out.diagnostics
            );
        }
    }

    #[tokio::test]
    async fn the_embedded_name_keeps_its_scope() {
        let purl = "pkg:npm/@a/b@1.0.0";
        let at = |name: &str| hosted_url("npm", name, "1.0.0", UUID_A, "b-1.0.0.tgz");
        let token_only = format!("https://patch.socket.dev/patch/npm/{TOKEN}/{UUID_A}/b-1.0.0.tgz");
        for (what, location, wired) in [
            ("scope as two segments", at("@a/b"), true),
            ("scope `@` percent-encoded", at("%40a/b"), true),
            ("token-only", token_only, true),
            ("wrong-url-scope", at("@c/b"), false),
            ("scope dropped", at("b"), false),
        ] {
            let out = discover(&lock(
                Some(1),
                &[node("~npm~@a+b@1.0.0", "@a/b", Some(SRI), Some(&location))],
            ))
            .await;
            if wired {
                assert_refs(&out, &[(purl, UUID_A, WiringMode::Hosted)]);
                assert!(out.diagnostics.is_empty(), "{what}: {:?}", out.diagnostics);
            } else {
                assert!(out.refs.is_empty(), "{what}: {:?}", out.refs);
                assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{what}");
            }
        }
        // A percent-encoded `/` is not Socket's spelling of a scope: hosted
        // identity refuses the url, so the node wires nothing, and its uuid
        // stays one discovery decides.
        let out = discover(&lock(
            Some(1),
            &[node(
                "~npm~@a+b@1.0.0",
                "@a/b",
                Some(SRI),
                Some(&at("%40a%2Fb")),
            )],
        ))
        .await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);
        assert!(out.recognizes(UUID_A, WiringMode::Hosted));
    }

    #[tokio::test]
    async fn git_remote_workspace_and_user_file_nodes_are_not_refs() {
        let nodes = [
            node("git~github_c:a+b~abc", "b", None, None),
            node(
                "remote~https_c++example.com+x.tgz",
                "x",
                Some(SRI),
                Some("https://example.com/x.tgz"),
            ),
            node("workspace~packages+a", "a", None, None),
            node(
                "file~vendor+left-pad",
                "left-pad",
                None,
                Some("vendor/left-pad"),
            ),
        ];
        let out = discover(&lock(Some(1), &nodes)).await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        assert!(out.elsewhere.is_empty(), "{:?}", out.elsewhere);
    }

    #[tokio::test]
    async fn vendored_nodes_must_match_the_path_rule_name_and_location() {
        let path = dir_path(UUID_B);
        let id = file_id(&path);
        let out = discover(&lock(Some(1), &[node(&id, "left-pad", None, Some(&path))])).await;
        assert_refs(&out, &[(PURL, UUID_B, WiringMode::Vendored)]);
        let out = discover(&lock(Some(1), &[node(&id, "left-pad", None, None)])).await;
        assert_refs(&out, &[(PURL, UUID_B, WiringMode::Vendored)]);

        let traversal =
            format!(".socket/vendor/npm/{UUID_B}/../left-pad-1.3.0/node_modules/left-pad");
        let cases = [
            (
                "slot [1] names another package",
                node(&id, "right-pad", None, Some(&path)),
            ),
            (
                "slot [3] names another path",
                node(&id, "left-pad", None, Some(&dir_path(UUID_A))),
            ),
            ("node_modules segment names another package", {
                let other =
                    format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0/node_modules/right-pad");
                node(&file_id(&other), "left-pad", None, Some(&other))
            }),
            ("non-semver version", {
                let other =
                    format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3/node_modules/left-pad");
                node(&file_id(&other), "left-pad", None, Some(&other))
            }),
            ("non-canonical uuid", {
                let other = dir_path(&UUID_B.to_uppercase());
                node(&file_id(&other), "left-pad", None, Some(&other))
            }),
            (
                "path traversal",
                node(&file_id(&traversal), "left-pad", None, Some(&traversal)),
            ),
            ("tgz of another package", {
                let other = format!(".socket/vendor/npm/{UUID_B}/right-pad-1.3.0.tgz");
                node(&file_id(&other), "left-pad", None, Some(&other))
            }),
        ];
        for (what, n) in cases {
            let out = discover(&lock(Some(1), &[n])).await;
            assert!(out.refs.is_empty(), "{what}: {:?}", out.refs);
            assert_eq!(
                diag_codes(&out),
                vec![DIAG_REF_INVALID],
                "{what}: {:?}",
                out.diagnostics
            );
        }
    }

    #[tokio::test]
    async fn a_legacy_encoded_vendored_node_is_a_ref() {
        let path = dir_path(UUID_B);
        let id = format!("file·{}", path.replace('/', "§"));
        let out = discover(&lock(Some(0), &[node(&id, "left-pad", None, Some(&path))])).await;
        assert_refs(&out, &[(PURL, UUID_B, WiringMode::Vendored)]);
    }

    /// REGRESSION (#471): vlt unpacks a `bundleDependencies` copy into its
    /// PARENT's store entry (`node_modules/.vlt/<parent id>/node_modules/
    /// <parent>/node_modules/<name>`), and `vlt-lock.json` has no node for
    /// it, so no rewire reaches it. An installed bundled copy of the ref's
    /// `name@version` contests a hosted and a vendored ref alike; one of
    /// another version, or a sibling dependency symlink, contests nothing.
    #[tokio::test]
    async fn an_installed_bundled_copy_contests_the_ref() {
        let bundled_contests = |out: &Discovery| {
            out.diagnostics
                .iter()
                .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.detail.contains("bundled"))
                .count()
        };
        let parent = "node_modules/.vlt/~npm~@bh+bund@1.0.0/node_modules/@bh/bund";
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        let path = dir_path(UUID_B);
        let wired = [
            (
                node("~npm~left-pad@1.3.0", "left-pad", Some(SRI), Some(&hosted)),
                UUID_A,
                WiringMode::Hosted,
            ),
            (
                node(&file_id(&path), "left-pad", None, Some(&path)),
                UUID_B,
                WiringMode::Vendored,
            ),
        ];
        for (wired_node, uuid, mode) in wired {
            let nodes = [
                node("~npm~@bh+bund@1.0.0", "@bh/bund", Some(UPSTREAM), None),
                wired_node,
            ];
            for (bundled_version, contested) in [("1.3.0", true), ("1.2.0", false)] {
                let p = Project::new();
                p.write("vlt-lock.json", lock(Some(1), &nodes));
                p.write(
                    &format!("{parent}/package.json"),
                    r#"{"name":"@bh/bund","version":"1.0.0"}"#,
                );
                p.write(
                    &format!("{parent}/node_modules/left-pad/package.json"),
                    format!(r#"{{"name":"left-pad","version":"{bundled_version}"}}"#),
                );
                let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
                // The store copies discovery read are recorded exactly as
                // the vlt heal's store probe reports them.
                assert_eq!(
                    out.vlt_bundled_copies.as_ref(),
                    Some(&crate::vendor::vlt_bundled::bundled_copies(p.root()).await)
                );
                assert_eq!(out.vlt_bundled_copies.as_ref().map(|c| c.len()), Some(1));
                if contested {
                    assert_refs(&out, &[]);
                    assert_eq!(
                        bundled_contests(&out),
                        1,
                        "{mode:?}: {:?}",
                        diag_codes(&out)
                    );
                    assert!(
                        out.diagnostics.iter().any(|d| d.detail.contains(parent)),
                        "the diagnostic names the copy: {:?}",
                        diag_codes(&out)
                    );
                    // Still a pin the lock records (#1195).
                    let shadowed: Vec<_> = out.shadowed.iter().map(|r| r.uuid.as_str()).collect();
                    assert_eq!(shadowed, [uuid], "{mode:?}");
                } else {
                    assert_refs(&out, &[(PURL, uuid, mode)]);
                    assert_eq!(bundled_contests(&out), 0, "{:?}", diag_codes(&out));
                    assert!(out.shadowed.is_empty(), "{mode:?}: {:?}", out.shadowed);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_same_version_registry_instance_withholds_the_lock_basis() {
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        let foreign = "https://npm.acme.example/left-pad/-/left-pad-1.3.0.tgz";
        let out = discover(&lock(
            Some(1),
            &[
                node("~npm~left-pad@1.3.0", "left-pad", Some(SRI), Some(&hosted)),
                node(
                    "~acme~left-pad@1.3.0",
                    "left-pad",
                    Some(UPSTREAM),
                    Some(foreign),
                ),
            ],
        ))
        .await;
        assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
        assert_eq!(out.refs[0].locked_integrity, None);
        assert!(!out.refs[0].lockfile_basis_ok());
        assert!(out.hosted_claim(PURL, UUID_A) == Some(true));

        let path = dir_path(UUID_B);
        let out = discover(&lock(
            Some(1),
            &[
                node(&file_id(&path), "left-pad", None, Some(&path)),
                node("~npm~left-pad@1.3.0", "left-pad", Some(UPSTREAM), None),
            ],
        ))
        .await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
        assert_eq!(out.vendored_claim(PURL, UUID_B, &path), Some(false));

        let out = discover(&lock(
            Some(1),
            &[
                node(&file_id(&path), "left-pad", None, Some(&path)),
                node("~npm~left-pad@1.4.0", "left-pad", Some(UPSTREAM), None),
            ],
        ))
        .await;
        assert_refs(&out, &[(PURL, UUID_B, WiringMode::Vendored)]);
    }

    #[tokio::test]
    async fn vendored_conflict_names_the_first_matching_source_in_lock_order() {
        let path = dir_path(UUID_B);
        let older = "remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.2.0.tgz";
        let exact = "remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.3.0.tgz";
        let git = "git~github_cfoo+left-pad~v1.3.0";
        for (first, second) in [(exact, git), (git, exact)] {
            let out = discover(&lock(
                Some(1),
                &[
                    node(older, "left-pad", Some(UPSTREAM), None),
                    node("file~other", "right-pad", None, None),
                    node(first, "left-pad", None, None),
                    node(&file_id(&path), "left-pad", None, Some(&path)),
                    node(second, "left-pad", None, None),
                    node("file~later", "left-pad", None, None),
                ],
            ))
            .await;
            assert!(out.refs.is_empty());
            assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
            let detail = &out.diagnostics[0].detail;
            assert!(detail.contains(first), "{detail}");
        }
    }

    #[tokio::test]
    async fn a_git_remote_or_file_node_of_the_package_withholds_the_lock_basis() {
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        let path = dir_path(UUID_B);
        let remote = "remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.3.0.tgz";
        for other in [
            node(remote, "left-pad", Some(UPSTREAM), None),
            node("git~github_cfoo+left-pad~v1.3.0", "left-pad", None, None),
            node(
                "file~vendor+left-pad",
                "left-pad",
                None,
                Some("vendor/left-pad"),
            ),
        ] {
            let out = discover(&lock(
                Some(1),
                &[
                    node("~npm~left-pad@1.3.0", "left-pad", Some(SRI), Some(&hosted)),
                    other.clone(),
                ],
            ))
            .await;
            assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
            assert_eq!(out.refs[0].locked_integrity, None, "{other}");
            assert!(!out.refs[0].lockfile_basis_ok(), "{other}");

            let out = discover(&lock(
                Some(1),
                &[
                    node(&file_id(&path), "left-pad", None, Some(&path)),
                    other.clone(),
                ],
            ))
            .await;
            assert!(out.refs.is_empty(), "{other}: {:?}", out.refs);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE], "{other}");
        }

        let older = "remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.2.0.tgz";
        let out = discover(&lock(
            Some(1),
            &[
                node("~npm~left-pad@1.3.0", "left-pad", Some(SRI), Some(&hosted)),
                node(older, "left-pad", Some(UPSTREAM), None),
                node("git~github_cfoo+right-pad~v1.3.0", "right-pad", None, None),
            ],
        ))
        .await;
        assert_eq!(
            out.refs[0].locked_integrity,
            Some(LockIntegrity::Sri(SRI.into()))
        );
    }

    #[tokio::test]
    async fn a_diagnosed_same_version_instance_withholds_the_lock_basis() {
        let hosted = url(UUID_A, "left-pad-1.3.0.tgz");
        let out = discover(&lock(
            Some(1),
            &[
                node("~npm~left-pad@1.3.0", "left-pad", Some(SRI), Some(&hosted)),
                node(
                    "~npm~left-pad@1.3.0~peer.0df72515a50372ba",
                    "left-pad",
                    Some(SRI),
                    Some(&url(UUID_A, "left-pad-1.4.0.tgz")),
                ),
            ],
        ))
        .await;
        assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
        assert_eq!(out.refs[0].locked_integrity, None);
        assert!(!out.refs[0].lockfile_basis_ok());
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);

        let path = dir_path(UUID_B);
        let out = discover(&lock(
            Some(1),
            &[
                node(&file_id(&path), "left-pad", None, Some(&path)),
                node("~npm~left-pad@1.3.0", "right-pad", Some(SRI), Some(&hosted)),
            ],
        ))
        .await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE]
        );
        assert_eq!(out.vendored_claim(PURL, UUID_B, &path), Some(false));
    }

    #[tokio::test]
    async fn unreadable_locks_are_no_wiring_source_but_are_recognized() {
        let good = lock(
            Some(1),
            &[node(
                "~npm~left-pad@1.3.0",
                "left-pad",
                Some(SRI),
                Some(&url(UUID_A, "left-pad-1.3.0.tgz")),
            )],
        );
        for (what, text) in [
            ("BOM", format!("\u{feff}{good}")),
            (
                "version 2",
                good.replace("\"lockfileVersion\": 1", "\"lockfileVersion\": 2"),
            ),
            (
                "version 1.0",
                good.replace("\"lockfileVersion\": 1", "\"lockfileVersion\": 1.0"),
            ),
            ("not an object", format!("[{good}]")),
            ("truncated", good[..good.len() - 12].to_string()),
        ] {
            let out = discover(&text).await;
            assert!(out.refs.is_empty(), "{what}: {:?}", out.refs);
            assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE], "{what}");
            assert!(out.recognizes(UUID_A, WiringMode::Hosted), "{what}");
            assert_eq!(out.hosted_claim(PURL, UUID_A), Some(false), "{what}");
        }
    }

    #[tokio::test]
    async fn only_the_root_lock_is_read() {
        let p = Project::new();
        p.write(
            "packages/a/vlt-lock.json",
            lock(
                Some(1),
                &[node(
                    "~npm~left-pad@1.3.0",
                    "left-pad",
                    Some(SRI),
                    Some(&url(UUID_A, "left-pad-1.3.0.tgz")),
                )],
            ),
        );
        let out = p.discover().await;
        assert!(
            out.refs.is_empty() && out.recognized.is_empty(),
            "{:?}",
            out.refs
        );
    }

    #[tokio::test]
    async fn a_registry_vlt_lock_contests_a_hosted_package_lock_and_vice_versa() {
        let p = Project::new();
        p.copy_fixture("redirect/npm/vlt/sibling-package-lock/input");
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 3,
                "packages": { "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": url(UUID_A, "left-pad-1.3.0.tgz"),
                    "integrity": SRI,
                } }
            })
            .to_string(),
        );
        let out = p.discover().await;
        assert!(
            !out.wires(PURL, UUID_A, WiringMode::Hosted),
            "{:?}",
            out.refs
        );
        assert!(
            diag_codes(&out).contains(&DIAG_REF_UNATTRIBUTABLE),
            "{:?}",
            out.diagnostics
        );

        let p = Project::new();
        p.copy_fixture("redirect/npm/vlt/sibling-package-lock/expected");
        let out = p.discover().await;
        assert!(out.wires(
            PURL,
            "11111111-1111-4111-8111-111111111111",
            WiringMode::Hosted
        ));
        assert!(
            !diag_codes(&out).contains(&DIAG_REF_UNATTRIBUTABLE),
            "both locks rewritten: {:?}",
            out.diagnostics
        );
    }

    #[tokio::test]
    async fn a_configured_patch_server_origin_counts() {
        let origin = "http://127.0.0.1:4026";
        let local =
            format!("{origin}/patch/npm/left-pad/1.3.0/{TOKEN}/{UUID_A}/left-pad-1.3.0.tgz");
        let text = lock(
            Some(1),
            &[node(
                "~npm~left-pad@1.3.0",
                "left-pad",
                Some(SRI),
                Some(&local),
            )],
        );
        let p = Project::new().with_origin(origin);
        p.write("vlt-lock.json", &text);
        let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
        assert_refs(&out, &[(PURL, UUID_A, WiringMode::Hosted)]);
        let out = discover(&text).await;
        assert!(out.refs.is_empty());
        assert_eq!(out.elsewhere.len(), 1, "{:?}", out.elsewhere);
    }
}
