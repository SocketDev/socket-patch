//! Manifest records a hosted pin has superseded, as `apply` treats them.
//!
//! A project patched in agent mode keeps a record per patch in
//! `.socket/manifest.json`. When `scan --mode hosted` later pins the same
//! package release to another patch in the lockfile, the record stays: the
//! install now brings the hosted patch's files, which are neither side of
//! the record, so applying it can only fail (or, for a record whose files
//! are not committed and no longer served, fail before anything is read).
//!
//! The lockfile decides what is installed, so `apply` leaves such a record
//! out of the run under a code of its own ([`SUPERSEDED_BY_HOSTED`]): it
//! needs none of its files, never fails for it, and `apply --check` does
//! not call it drift. `rollback` and `remove` read the same state through
//! [`superseded_by_hosted`], and `vex` reports it as `vex_record_superseded`.
//!
//! Only a pin a lockfile installs counts: wiring no lock installs any more
//! and wiring that cannot be tied to one package release do not. A record
//! whose own patch is pinned is not superseded: its files are the
//! installed ones.

use std::collections::HashMap;

use socket_patch_core::crawlers::types::Ecosystem;
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::utils::purl::gem_platform_qualifier;
use socket_patch_core::utils::purl::normalize_purl;
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::vex::discover::PatchedRef;

use crate::args::GlobalArgs;
use crate::json_envelope::{PatchAction, PatchEvent, RunWarning};

/// The `errorCode` of a superseded record's `skipped` event, the code of
/// its run warning, and its code in telemetry.
pub(crate) const SUPERSEDED_BY_HOSTED: &str = "superseded_by_hosted";

/// A manifest record whose package release a lockfile pins to another
/// hosted patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Superseded {
    /// The manifest key.
    pub(crate) purl: String,
    /// The patch the record names.
    pub(crate) uuid: String,
    /// The hosted patch the lockfiles pin instead.
    pub(crate) hosted_uuid: String,
    /// The root-relative files that pin it: sorted, never empty.
    pub(crate) files: Vec<String>,
    /// The manifest that holds the record, as the run named it
    /// (`--manifest-path`): where the remedy says to delete the entry.
    pub(crate) manifest: String,
}

impl Superseded {
    /// The reason of the `skipped` event: which patch is installed
    /// instead, where it is pinned, and what to do with the record.
    pub(crate) fn detail(&self) -> String {
        format!(
            "The hosted patch {} pinned in {} replaces the patch {} this record names, and an \
             install brings the hosted patch's files; the record is skipped. Delete its entry \
             from the patch manifest ({})",
            crate::ui::short_uuid(&self.hosted_uuid),
            self.files.join(", "),
            crate::ui::short_uuid(&self.uuid),
            self.manifest,
        )
    }

    /// The record's `skipped` event (`errorCode: "superseded_by_hosted"`),
    /// under the patch the record names.
    pub(crate) fn event(&self) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone())
            .with_uuid(&self.uuid)
            .with_reason(SUPERSEDED_BY_HOSTED, self.detail())
    }

    /// The record as a run warning: the human line, and what an envelope
    /// with no event of its own for it (a nested apply's caller) carries.
    pub(crate) fn warning(&self) -> RunWarning {
        RunWarning::new(
            SUPERSEDED_BY_HOSTED,
            format!("{}: {}", normalize_purl(&self.purl), self.detail()),
        )
    }
}

/// Manifest records a live hosted pin has superseded (#933): purl -> the
/// hosted uuid the lockfiles wire for the same package release, when no
/// hosted pin for that release carries the record's own uuid. An agent →
/// hosted migration whose patch was replaced meanwhile leaves exactly this:
/// record A in the manifest, the lock pinning B. `vex` reports the same
/// state as `vex_record_superseded`.
pub(crate) fn superseded_by_hosted(
    manifest: &PatchManifest,
    pins: &[HostedPin],
) -> HashMap<String, String> {
    manifest
        .patches
        .iter()
        .filter_map(|(purl, record)| {
            let pkg = PurlKey::new(purl);
            let same: Vec<&HostedPin> = pins
                .iter()
                .filter(|pin| PurlKey::new(&pin.purl) == pkg)
                .collect();
            if same.iter().any(|pin| pin.uuid == record.uuid) {
                return None;
            }
            same.first().map(|pin| (purl.clone(), pin.uuid.clone()))
        })
        .collect()
}

/// The records of `manifest` in the run's `--ecosystems` scope that `pins`
/// supersede, sorted by manifest key.
pub(crate) fn classify(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    pins: &[HostedPin],
) -> Vec<Superseded> {
    let mut superseded: Vec<Superseded> = superseded_by_hosted(manifest, pins)
        .into_iter()
        .filter(|(purl, _)| common.purl_ecosystem_selected(purl) && !names_one_build(purl))
        .filter_map(|(purl, hosted_uuid)| {
            let key = PurlKey::new(&purl);
            let pin = pins
                .iter()
                .find(|pin| pin.uuid == hosted_uuid && PurlKey::new(&pin.purl) == key)?;
            Some(Superseded {
                uuid: manifest.patches.get(&purl)?.uuid.clone(),
                hosted_uuid,
                files: pin.files.clone(),
                manifest: common.manifest_path.clone(),
                purl,
            })
        })
        .collect();
    superseded.sort_by(|a, b| a.purl.cmp(&b.purl));
    superseded
}

/// Whether `purl` is a record of one build of a release that installs
/// beside the release's other builds: a platform gem
/// (`?platform=x86_64-linux`) or a qualified record of another ecosystem
/// (a Maven `?classifier=…` jar). Each build has a patch of its own, while
/// the lockfile walk reads one patch for the release (for a gem, the
/// fix's source patch), so the uuids differ also when the pin is the
/// record's own fix. Nothing on disk tells the two cases apart: such a
/// record is never called superseded here, and applies as it did before.
///
/// Not one of these, though qualified:
///
/// - the ruby-platform gem (`?platform=ruby`, the spelling a pure-Ruby
///   gem's patch is published under): it is the release itself, and its
///   patch is the one the lockfile names;
/// - a PyPI record (`?artifact_id=…`, as every PyPI record has): a PyPI
///   pin names the release, not one of its artifacts, and the lock entry
///   it rewrites installs the pinned artifact in place of the release's
///   own files.
fn names_one_build(purl: &str) -> bool {
    match Ecosystem::from_purl(purl) {
        Some(Ecosystem::Pypi) => false,
        Some(Ecosystem::Gem) => gem_platform_qualifier(purl).is_some(),
        _ => purl.contains(['?', '#']),
    }
}

/// The records of `manifest` that a hosted pin of the project's lockfiles
/// supersedes.
///
/// Walks the lockfiles, and only when the run could be about one: a
/// project run (a global run patches copies no project lockfile installs)
/// with a record in scope, in a project one of whose own files names a
/// patch server ([`names_a_patch_server`]). `apply` runs after every
/// install, and a project with no hosted patch pays one read of its
/// lockfiles for this, not a parse of each. Lockfiles that cannot be read
/// pin nothing, so every record applies as it did before.
pub(crate) async fn detect(common: &GlobalArgs, manifest: &PatchManifest) -> Vec<Superseded> {
    if !super::project_state_in_scope(common)
        || !manifest
            .patches
            .keys()
            .any(|purl| common.purl_ecosystem_selected(purl))
    {
        return Vec::new();
    }
    // The lockfiles of the tree this run patches: `--cwd`, also when
    // `--manifest-path` reads another project's manifest. That project's
    // lockfiles do not decide what is installed here.
    let root = common.cwd.clone();
    let hosts = patch_server_hosts(common);
    let searched = root.clone();
    let named = tokio::task::spawn_blocking(move || names_a_patch_server(&searched, &hosts))
        .await
        .unwrap_or(false);
    if !named {
        return Vec::new();
    }
    // Only the pins that decide the install: not one with an unpatched
    // copy of the release installed beside it, nor a lock entry the
    // package manager's next resolve drops (`Discovery::shadowed`), nor
    // one whose wiring a build may bypass (`Discovery::unattested`: a
    // shrinkwrap npm 12 does not read, a `deno.lock` beside the npm lock).
    // A record beside such a pin may still have a copy to patch.
    let discovery = super::discover_wiring(common, &root).await;
    let decides = |r: &&PatchedRef| {
        !discovery
            .unattested
            .iter()
            .any(|mark| mark.uuid == r.uuid && PurlKey::same(&mark.purl, &r.purl))
    };
    classify(
        common,
        manifest,
        &HostedPin::from_refs(discovery.refs.iter().filter(decides)),
    )
}

/// A file larger than this is not searched: no lockfile is this large.
const SEARCHED_FILE_LIMIT: u64 = 64 * 1024 * 1024;

/// How much of a file is held at a time while it is searched.
const SEARCH_CHUNK: usize = 64 * 1024;

/// The hosts whose URLs count as hosted patch references in this run:
/// Socket's patch server and the operator's (`--patch-server-url`,
/// `--patch-mirror-url`), each as the lowercase host of the parsed URL.
/// The port and the credentials are left out, as the lockfile walk
/// compares parsed URLs and a lockfile may spell either differently.
fn patch_server_hosts(common: &GlobalArgs) -> Vec<String> {
    let mut hosts = vec![socket_patch_core::origin::SOCKET_PATCH_SERVER_HOST.to_ascii_lowercase()];
    for origin in super::hosted_unwind::patch_server_origins(common) {
        // A mirror's entry is its base URL behind a `mirror+` marker.
        let url = origin
            .trim()
            .strip_prefix("mirror+")
            .unwrap_or(origin.trim());
        // `scheme://host[:port]` of the parsed URL, host in lowercase.
        let Some(parsed) = socket_patch_core::origin::bare_origin(url) else {
            continue;
        };
        let authority = parsed.split_once("://").map_or("", |(_, rest)| rest);
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
            _ => authority,
        }
        .to_ascii_lowercase();
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// Whether a file directly in `root`, or hosted Gradle's index under its
/// `.socket/`, names one of `hosts`. A hosted pin is a URL on a patch
/// server, written in the project's lockfile or beside it (`.npmrc`,
/// `Gemfile`, `pyproject.toml`), so a project none of whose own files
/// names one is taken to have no pin. The bytes are only searched, a chunk
/// at a time and without regard to letter case: no file is parsed or held
/// whole, and nothing else outside `root` or below it is opened. A pin
/// written only in another file below `root` (a Rush `common/config/rush/`
/// lock, a workspace member's own lockfile, a Maven parent pom in a
/// subdirectory) is therefore not seen, and its record applies as it did
/// before this module existed.
fn names_a_patch_server(root: &std::path::Path, hosts: &[String]) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    // Hosted Gradle keeps its URLs in an index of its own under
    // `.socket/`; the root settings file only applies a script from there.
    let gradle_index = root.join(socket_patch_core::patch::redirect::gradle::HOSTED_INDEX_REL);
    let entries = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .chain(std::iter::once(gradle_index));
    entries.into_iter().any(|path| {
        // Through a link, as the lockfile readers read it.
        let searched = std::fs::metadata(&path)
            .is_ok_and(|meta| meta.is_file() && meta.len() <= SEARCHED_FILE_LIMIT);
        searched && std::fs::File::open(&path).is_ok_and(|file| names_a_host(file, hosts))
    })
}

/// Whether what `file` yields names one of `hosts` (each lowercase).
/// Read [`SEARCH_CHUNK`] bytes at a time; the tail of each chunk is kept
/// in front of the next, so a host that straddles two chunks is found.
fn names_a_host(mut file: impl std::io::Read, hosts: &[String]) -> bool {
    let keep = hosts.iter().map(String::len).max().unwrap_or(1).max(1) - 1;
    let mut window = vec![0u8; keep + SEARCH_CHUNK];
    let mut held = 0;
    loop {
        let read = match file.read(&mut window[held..]) {
            Ok(0) => return false,
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        let filled = held + read;
        window[held..filled].make_ascii_lowercase();
        if hosts
            .iter()
            .any(|host| contains(&window[..filled], host.as_bytes()))
        {
            return true;
        }
        held = filled.min(keep);
        window.copy_within(filled - held..filled, 0);
    }
}

/// Whether `haystack` holds `needle` (never empty here).
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return false;
    };
    let mut from = 0;
    while let Some(at) = haystack[from..].iter().position(|&byte| byte == first) {
        let start = from + at + 1;
        if haystack[start..].starts_with(rest) {
            return true;
        }
        from = start;
    }
    false
}

/// Take the `superseded` records out of `manifest`, so that nothing later
/// in the run stages, crawls or judges them.
pub(crate) fn without(manifest: &mut PatchManifest, superseded: &[Superseded]) {
    for record in superseded {
        manifest.patches.remove(&record.purl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use socket_patch_core::manifest::schema::PatchRecord;

    const RECORDED: &str = "11111111-1111-4111-8111-111111111111";
    const HOSTED: &str = "22222222-2222-4222-8222-222222222222";

    #[derive(Parser)]
    struct Harness {
        #[command(flatten)]
        common: GlobalArgs,
    }

    /// Parses `argv` as a run would, `SOCKET_*` variables included: a test
    /// that calls this is `#[serial]`, because `args::tests` sets those
    /// variables to values the parser rejects (and the parser then exits).
    fn common(argv: &[&str]) -> GlobalArgs {
        let mut full = vec!["test"];
        full.extend_from_slice(argv);
        Harness::parse_from(full).common
    }

    fn record(uuid: &str) -> PatchRecord {
        serde_json::from_value(serde_json::json!({
            "uuid": uuid,
            "exportedAt": "2024-01-01T00:00:00Z",
            "files": {},
            "vulnerabilities": {},
            "description": "",
            "license": "MIT",
            "tier": "free",
        }))
        .unwrap()
    }

    fn manifest(records: &[(&str, &str)]) -> PatchManifest {
        let mut manifest = PatchManifest::new();
        for (purl, uuid) in records {
            manifest.patches.insert(purl.to_string(), record(uuid));
        }
        manifest
    }

    fn pin(purl: &str, uuid: &str) -> HostedPin {
        HostedPin {
            purl: purl.to_string(),
            uuid: uuid.to_string(),
            files: vec!["package-lock.json".to_string()],
        }
    }

    #[test]
    fn superseded_by_hosted_needs_a_pin_with_another_uuid() {
        let manifest = manifest(&[("pkg:npm/foo@1.0.0", "aaaa"), ("pkg:npm/bar@2.0.0", "cccc")]);
        let pins = vec![
            pin("pkg:npm/foo@1.0.0", "bbbb"),
            // bar's hosted pin carries the record's own uuid: not superseded.
            pin("pkg:npm/bar@2.0.0", "cccc"),
        ];
        assert_eq!(
            superseded_by_hosted(&manifest, &pins),
            HashMap::from([("pkg:npm/foo@1.0.0".to_string(), "bbbb".to_string())])
        );
        assert!(superseded_by_hosted(&manifest, &[]).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn a_pin_of_another_patch_supersedes_the_record() {
        let manifest = manifest(&[
            ("pkg:npm/left-pad@1.3.0", RECORDED),
            ("pkg:npm/is-odd@3.0.1", RECORDED),
        ]);
        let found = classify(
            &common(&[]),
            &manifest,
            &[pin("pkg:npm/left-pad@1.3.0", HOSTED)],
        );
        assert_eq!(
            found,
            vec![Superseded {
                purl: "pkg:npm/left-pad@1.3.0".to_string(),
                uuid: RECORDED.to_string(),
                hosted_uuid: HOSTED.to_string(),
                files: vec!["package-lock.json".to_string()],
                manifest: ".socket/manifest.json".to_string(),
            }]
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_pin_of_the_records_own_patch_does_not() {
        let manifest = manifest(&[("pkg:npm/left-pad@1.3.0", RECORDED)]);
        let pins = [
            pin("pkg:npm/left-pad@1.3.0", HOSTED),
            pin("pkg:npm/left-pad@1.3.0", RECORDED),
        ];
        assert!(classify(&common(&[]), &manifest, &pins).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn a_pin_of_another_release_does_not() {
        let manifest = manifest(&[("pkg:npm/left-pad@1.3.0", RECORDED)]);
        let pins = [pin("pkg:npm/left-pad@1.2.0", HOSTED)];
        assert!(classify(&common(&[]), &manifest, &pins).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn a_record_outside_the_ecosystem_scope_is_left_alone() {
        let manifest = manifest(&[("pkg:npm/left-pad@1.3.0", RECORDED)]);
        let pins = [pin("pkg:npm/left-pad@1.3.0", HOSTED)];
        assert!(classify(&common(&["--ecosystems", "pypi"]), &manifest, &pins).is_empty());
        assert_eq!(
            classify(&common(&["--ecosystems", "npm"]), &manifest, &pins).len(),
            1
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_qualified_record_is_matched_by_its_package_release() {
        let manifest = manifest(&[("pkg:pypi/six@1.16.0?artifact_id=abc", RECORDED)]);
        let pins = [pin("pkg:pypi/six@1.16.0", HOSTED)];
        assert_eq!(classify(&common(&[]), &manifest, &pins).len(), 1);
    }

    #[test]
    fn the_event_names_both_patches_and_the_file() {
        let superseded = Superseded {
            purl: "pkg:npm/left-pad@1.3.0".to_string(),
            uuid: RECORDED.to_string(),
            hosted_uuid: HOSTED.to_string(),
            files: vec!["package-lock.json".to_string()],
            manifest: "config/patches.json".to_string(),
        };
        let event = superseded.event();
        assert_eq!(event.action, PatchAction::Skipped);
        assert_eq!(event.uuid.as_deref(), Some(RECORDED));
        assert_eq!(event.error_code.as_deref(), Some(SUPERSEDED_BY_HOSTED));
        let reason = event.reason.unwrap();
        assert!(reason.starts_with(
            "The hosted patch 22222222 pinned in package-lock.json replaces the patch 11111111"
        ));
        // The manifest the run read, not always the default one.
        assert!(reason.ends_with("from the patch manifest (config/patches.json)"));
        assert!(superseded
            .warning()
            .detail
            .starts_with("pkg:npm/left-pad@1.3.0: The hosted patch 22222222"));
    }

    /// A record of one build of a release (a platform gem, a Maven
    /// classifier jar) has its build's patch, while the lockfile names one
    /// patch for the release: the uuids differ also when the pin is the
    /// record's own fix, so it is never called superseded. A record of the
    /// release itself is judged as any other: an unqualified one, the
    /// ruby-platform gem's (`?platform=ruby`, as the patch service spells
    /// a pure-Ruby gem's patch), and a PyPI record, whose pin covers every
    /// artifact.
    #[test]
    #[serial_test::serial]
    fn a_record_of_one_build_of_a_release_is_never_superseded() {
        let manifest = manifest(&[
            ("pkg:gem/nokogiri@1.18.10?platform=arm64-darwin", RECORDED),
            ("pkg:gem/rack@3.1.0", RECORDED),
            ("pkg:gem/rails@7.0.0?platform=ruby", RECORDED),
            ("pkg:maven/g/a@1.0.0?classifier=sources", RECORDED),
            ("pkg:maven/g/b@1.0.0", RECORDED),
            ("pkg:pypi/six@1.16.0?artifact_id=tar-gz", RECORDED),
        ]);
        let pins = [
            pin("pkg:gem/nokogiri@1.18.10", HOSTED),
            pin("pkg:gem/rack@3.1.0", HOSTED),
            pin("pkg:gem/rails@7.0.0", HOSTED),
            pin("pkg:maven/g/a@1.0.0", HOSTED),
            pin("pkg:maven/g/b@1.0.0", HOSTED),
            pin("pkg:pypi/six@1.16.0", HOSTED),
        ];
        let found = classify(&common(&[]), &manifest, &pins);
        assert_eq!(
            found.iter().map(|s| s.purl.as_str()).collect::<Vec<_>>(),
            [
                "pkg:gem/rack@3.1.0",
                "pkg:gem/rails@7.0.0?platform=ruby",
                "pkg:maven/g/b@1.0.0",
                "pkg:pypi/six@1.16.0?artifact_id=tar-gz",
            ]
        );
        assert!(names_one_build("pkg:gem/a@1?x=1&platform=java"));
        assert!(!names_one_build("pkg:gem/a@1?platform=ruby"));
        assert!(!names_one_build("pkg:gem/platform=a@1"));
        assert!(!names_one_build("pkg:pypi/a@1?artifact_id=x"));
    }

    /// Hosted Gradle writes its URLs to an index under `.socket/`, not to
    /// a file directly in the project.
    #[test]
    #[serial_test::serial]
    fn the_gradle_hosted_index_is_searched_too() {
        let tmp = tempfile::tempdir().unwrap();
        let hosts = patch_server_hosts(&common(&[]));
        std::fs::write(
            tmp.path().join("settings.gradle"),
            "apply from: '.socket/gradle/socket-hosted.settings.gradle'\n",
        )
        .unwrap();
        assert!(!names_a_patch_server(tmp.path(), &hosts));
        let index = tmp
            .path()
            .join(socket_patch_core::patch::redirect::gradle::HOSTED_INDEX_REL);
        std::fs::create_dir_all(index.parent().unwrap()).unwrap();
        std::fs::write(&index, "g:a:1.0\thttps://patch.socket.dev/patch/maven/x\n").unwrap();
        assert!(names_a_patch_server(tmp.path(), &hosts));
    }

    #[test]
    #[serial_test::serial]
    fn a_patch_server_is_looked_for_in_the_projects_own_files() {
        let tmp = tempfile::tempdir().unwrap();
        let hosts = patch_server_hosts(&common(&[]));
        assert_eq!(hosts, ["patch.socket.dev"]);
        assert!(!names_a_patch_server(tmp.path(), &hosts));
        std::fs::write(tmp.path().join("package-lock.json"), "{ \"packages\": {} }").unwrap();
        // A file below the project is not one of its own.
        std::fs::create_dir(tmp.path().join("docs")).unwrap();
        std::fs::write(
            tmp.path().join("docs").join("notes.md"),
            "https://patch.socket.dev/",
        )
        .unwrap();
        assert!(!names_a_patch_server(tmp.path(), &hosts));
        std::fs::write(
            tmp.path().join(".npmrc"),
            "registry=https://patch.socket.dev/patch-registry/npm/\n",
        )
        .unwrap();
        assert!(names_a_patch_server(tmp.path(), &hosts));
        assert!(!names_a_patch_server(&tmp.path().join("missing"), &hosts));
    }

    #[test]
    #[serial_test::serial]
    fn the_operators_patch_server_counts_beside_sockets_own() {
        let hosts = patch_server_hosts(&common(&[
            "--patch-server-url",
            "http://127.0.0.1:8123/base",
        ]));
        assert_eq!(hosts, ["patch.socket.dev", "127.0.0.1"]);
    }

    /// The host is the parsed URL's, as the lockfile walk compares it:
    /// lowercase, without the port or the credentials, a mirror's too.
    #[test]
    #[serial_test::serial]
    fn an_operators_host_is_searched_for_as_the_walk_compares_it() {
        let hosts = patch_server_hosts(&common(&[
            "--patch-server-url",
            "https://user:secret@Patches.Corp.Example:443/",
            "--patch-mirror-url",
            "https://Mirror.Corp.Example/artifactory/api/npm/socket/",
        ]));
        assert_eq!(
            hosts,
            [
                "patch.socket.dev",
                "patches.corp.example",
                "mirror.corp.example"
            ]
        );
    }

    /// A host is found in any letter case, and where it straddles two of
    /// the chunks a file is read in.
    #[test]
    fn a_host_is_found_in_any_case_and_across_a_chunk_boundary() {
        let hosts = ["patch.socket.dev".to_string()];
        assert!(names_a_host(&b"https://Patch.Socket.DEV/patch"[..], &hosts));
        assert!(!names_a_host(&b"https://patch.socket.de/patch"[..], &hosts));
        assert!(!names_a_host(&b""[..], &hosts));
        for split in 1..hosts[0].len() {
            let mut text = vec![b' '; SEARCH_CHUNK - split];
            text.extend_from_slice(b"patch.socket.dev");
            text.extend(vec![b' '; SEARCH_CHUNK]);
            // One byte at a time, then whole chunks.
            assert!(names_a_host(OneByte(&text), &hosts), "split {split}");
            assert!(names_a_host(&text[..], &hosts), "split {split}");
        }
    }

    /// A read that was interrupted is tried again, not taken for the end.
    #[test]
    fn an_interrupted_read_is_retried() {
        struct Interrupted<'a>(bool, &'a [u8]);
        impl std::io::Read for Interrupted<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.0, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.1.read(buf)
            }
        }
        let hosts = ["patch.socket.dev".to_string()];
        assert!(names_a_host(
            Interrupted(false, b"https://patch.socket.dev/"),
            &hosts
        ));
    }

    /// A reader that yields one byte per read.
    struct OneByte<'a>(&'a [u8]);
    impl std::io::Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some((&first, rest)) = self.0.split_first() else {
                return Ok(0);
            };
            buf[0] = first;
            self.0 = rest;
            Ok(1)
        }
    }

    #[test]
    fn contains_finds_a_needle_at_either_end_and_after_a_false_start() {
        assert!(contains(b"patch.socket.dev", b"patch.socket.dev"));
        assert!(contains(b"xx patch.socket.dev", b"patch.socket.dev"));
        assert!(contains(b"patch.patch.socket.dev/", b"patch.socket.dev"));
        assert!(!contains(b"patch.socket.de", b"patch.socket.dev"));
        assert!(!contains(b"", b"patch.socket.dev"));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_lockfiles_are_walked_only_when_a_pin_could_matter() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().to_str().unwrap();
        let manifest = manifest(&[("pkg:npm/left-pad@1.3.0", RECORDED)]);
        let discoveries = || crate::commands::DISCOVERIES.with(|n| n.get());
        let before = discoveries();
        // No file of the project names a patch server: the common case.
        assert!(detect(&common(&["--cwd", cwd]), &manifest).await.is_empty());
        std::fs::write(
            tmp.path().join("package-lock.json"),
            "{ \"note\": \"https://patch.socket.dev/\" }",
        )
        .unwrap();
        // A global run, a scope with no record in it, an empty manifest.
        assert!(detect(&common(&["--cwd", cwd, "--global"]), &manifest)
            .await
            .is_empty());
        assert!(
            detect(&common(&["--cwd", cwd, "--ecosystems", "pypi"]), &manifest)
                .await
                .is_empty()
        );
        assert!(detect(&common(&["--cwd", cwd]), &PatchManifest::new())
            .await
            .is_empty());
        assert_eq!(discoveries(), before);
        // A project run with a record in scope, where one does.
        assert!(detect(&common(&["--cwd", cwd]), &manifest).await.is_empty());
        assert_eq!(discoveries(), before + 1);
    }

    /// The gate must never say no where the lockfile walk finds a pin: over
    /// every hosted fixture the rewriters are tested against, a project the
    /// walk finds a pin in is one the gate lets through.
    #[tokio::test]
    async fn the_gate_passes_every_fixture_project_that_holds_a_pin() {
        use socket_patch_core::patch::redirect::upstream::HostedInventory;
        fn expected_dirs(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().filter_map(Result::ok) {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                if path.file_name().is_some_and(|name| name == "expected") {
                    found.push(path);
                } else {
                    expected_dirs(&path, found);
                }
            }
        }
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../socket-patch-core/tests/fixtures/redirect");
        let mut projects = Vec::new();
        expected_dirs(&fixtures, &mut projects);
        projects.sort();
        let hosts = [socket_patch_core::origin::SOCKET_PATCH_SERVER_HOST.to_string()];
        let (mut pinned, mut missed) = (0, Vec::new());
        for project in &projects {
            let discovery = socket_patch_core::vex::discover_patched_refs(project).await;
            if HostedInventory::of(&discovery).pins.is_empty() {
                continue;
            }
            pinned += 1;
            if !names_a_patch_server(project, &hosts) {
                missed.push(project.strip_prefix(&fixtures).unwrap().to_path_buf());
            }
        }
        assert!(pinned >= 50, "only {pinned} fixture projects hold a pin");
        assert!(missed.is_empty(), "the gate misses: {missed:#?}");
    }
}
