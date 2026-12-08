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
//! not call it drift. `rollback`, `remove` and `vex` read the same state
//! through [`superseded_by_hosted`](super::rollback::superseded_by_hosted).
//!
//! Only a pin a lockfile installs counts: wiring no lock installs any more
//! and wiring that cannot be tied to one package release do not. A record
//! whose own patch is pinned is not superseded: its files are the
//! installed ones.

use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::utils::purl::normalize_purl;
use socket_patch_core::utils::purl_key::PurlKey;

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
}

impl Superseded {
    /// The reason of the `skipped` event: which patch is installed
    /// instead, where it is pinned, and what to do with the record.
    pub(crate) fn detail(&self) -> String {
        format!(
            "The hosted patch {} pinned in {} replaces the patch {} this record names, and an \
             install brings the hosted patch's files; the record is skipped. Delete its entry \
             from the patch manifest (.socket/manifest.json)",
            crate::ui::short_uuid(&self.hosted_uuid),
            self.files.join(", "),
            crate::ui::short_uuid(&self.uuid),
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

/// The records of `manifest` in the run's `--ecosystems` scope that `pins`
/// supersede, sorted by manifest key.
pub(crate) fn classify(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    pins: &[HostedPin],
) -> Vec<Superseded> {
    let mut superseded: Vec<Superseded> = super::rollback::superseded_by_hosted(manifest, pins)
        .into_iter()
        .filter(|(purl, _)| common.purl_ecosystem_selected(purl))
        .filter_map(|(purl, hosted_uuid)| {
            let key = PurlKey::new(&purl);
            let pin = pins
                .iter()
                .find(|pin| pin.uuid == hosted_uuid && PurlKey::new(&pin.purl) == key)?;
            Some(Superseded {
                uuid: manifest.patches.get(&purl)?.uuid.clone(),
                hosted_uuid,
                files: pin.files.clone(),
                purl,
            })
        })
        .collect();
    superseded.sort_by(|a, b| a.purl.cmp(&b.purl));
    superseded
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
    let root = common.project_root();
    let named = names_a_patch_server(&root, &patch_server_hosts(common));
    if !named {
        return Vec::new();
    }
    let inventory = super::hosted_inventory(common, &root).await;
    classify(common, manifest, &inventory.pins)
}

/// A file larger than this is not searched: no lockfile is this large.
const SEARCHED_FILE_LIMIT: u64 = 64 * 1024 * 1024;

/// The hosts whose URLs count as hosted patch references in this run:
/// Socket's patch server and the operator's (`--patch-server-url`,
/// `--patch-mirror-url`), each as `host[:port]`.
fn patch_server_hosts(common: &GlobalArgs) -> Vec<String> {
    let mut hosts = vec![socket_patch_core::origin::SOCKET_PATCH_SERVER_HOST.to_string()];
    for origin in super::hosted_unwind::patch_server_origins(common) {
        let rest = origin
            .split_once("://")
            .map_or(origin.as_str(), |(_, rest)| rest);
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if !host.is_empty() && !hosts.iter().any(|have| have == host) {
            hosts.push(host.to_string());
        }
    }
    hosts
}

/// Whether a file directly in `root` names one of `hosts`. A hosted pin is
/// a URL on a patch server, written in the project's lockfile or beside it
/// (`.npmrc`, `Gemfile`, `pyproject.toml`), so a project none of whose own
/// files names one is taken to have no pin. The bytes are only searched: no
/// file is parsed, and nothing outside `root` or below it is opened. A pin
/// written only in a file below `root` (a Rush `common/config/rush/` lock,
/// a workspace member's own lockfile) is therefore not seen, and its record
/// applies as it did before this module existed.
fn names_a_patch_server(root: &std::path::Path, hosts: &[String]) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let path = entry.path();
        // Through a link, as the lockfile readers read it.
        let searched = std::fs::metadata(&path)
            .is_ok_and(|meta| meta.is_file() && meta.len() <= SEARCHED_FILE_LIMIT);
        searched
            && std::fs::read(&path)
                .is_ok_and(|bytes| hosts.iter().any(|host| contains(&bytes, host.as_bytes())))
    })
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
            }]
        );
    }

    #[test]
    fn a_pin_of_the_records_own_patch_does_not() {
        let manifest = manifest(&[("pkg:npm/left-pad@1.3.0", RECORDED)]);
        let pins = [
            pin("pkg:npm/left-pad@1.3.0", HOSTED),
            pin("pkg:npm/left-pad@1.3.0", RECORDED),
        ];
        assert!(classify(&common(&[]), &manifest, &pins).is_empty());
    }

    #[test]
    fn a_pin_of_another_release_does_not() {
        let manifest = manifest(&[("pkg:npm/left-pad@1.3.0", RECORDED)]);
        let pins = [pin("pkg:npm/left-pad@1.2.0", HOSTED)];
        assert!(classify(&common(&[]), &manifest, &pins).is_empty());
    }

    #[test]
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
        };
        let event = superseded.event();
        assert_eq!(event.action, PatchAction::Skipped);
        assert_eq!(event.uuid.as_deref(), Some(RECORDED));
        assert_eq!(event.error_code.as_deref(), Some(SUPERSEDED_BY_HOSTED));
        let reason = event.reason.unwrap();
        assert!(reason.starts_with(
            "The hosted patch 22222222 pinned in package-lock.json replaces the patch 11111111"
        ));
        assert!(superseded
            .warning()
            .detail
            .starts_with("pkg:npm/left-pad@1.3.0: The hosted patch 22222222"));
    }

    #[test]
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
    fn the_operators_patch_server_counts_beside_sockets_own() {
        let hosts = patch_server_hosts(&common(&[
            "--patch-server-url",
            "http://127.0.0.1:8123/base",
        ]));
        assert_eq!(hosts, ["patch.socket.dev", "127.0.0.1:8123"]);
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
