//! Manifest records a lockfile-wired hosted patch superseded, as `apply`
//! and `apply --check` treat them.
//!
//! An agent-mode project records patch A in the manifest. A later hosted
//! scan wires a newer patch B of the same release into the lockfile and
//! leaves record A in place. The package manager then installs B's build,
//! whose files are neither side of record A, so the record can neither be
//! applied nor verified there. Nothing is wrong with that copy: the
//! lockfile owns the package now. `vex` attests only what the lockfile
//! wires (`vex_record_superseded`) and `rollback` leaves the copy to the
//! lockfile restore (`rollback_record_superseded`); here the record is a
//! skip under a code of its own ([`PATCH_SUPERSEDED`]) that never fails
//! the run.
//!
//! Only a copy the superseding patch explains is skipped: it holds
//! another build of the release ([`holds_another_build`]; for a release
//! with variant records, a copy no variant matches that is another build
//! of one of them), and nothing was written to it. A copy the
//! record still applies to (its original bytes, where the install has not
//! caught up with the lockfile) is patched as before, and every other
//! failure stands. `apply` and `apply --check` judge each copy by the same
//! rule, so the check never calls a copy in sync that `apply` would patch
//! or fail.
//!
//! A superseded record's patch files are not required either. The patch
//! it names was replaced, so its files are often neither committed nor
//! served any more, and the skip reads none of them: the staging gate
//! (`fetch_stage`) lets such a record through without them
//! ([`Superseded::among`]). A copy the record still applies to then fails
//! for want of them, by name, with what puts it right
//! ([`without_files_remedy`]).
//!
//! Maven records are left out: their copies are patched and checked by
//! rules of their own.

use std::collections::HashMap;
use std::path::Path;

use socket_patch_core::crawlers::Ecosystem;
use socket_patch_core::manifest::schema::{PatchFileInfo, PatchManifest};
use socket_patch_core::patch::apply::{verify_file_patch, ApplyResult, VerifyStatus};
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::utils::purl::normalize_purl;
use socket_patch_core::utils::purl_key::PurlKey;

use crate::args::GlobalArgs;
use crate::json_envelope::{PatchAction, PatchEvent, RunWarning};

/// The `errorCode` of a superseded record's `skipped` event and the code
/// of its run warning.
pub(crate) const PATCH_SUPERSEDED: &str = "patch_superseded";

/// One record `apply` skipped because a lockfile-wired hosted patch
/// superseded it. It is a `skipped` event and a warning, never a failure
/// and never an apply result.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SupersededRecord {
    /// The manifest key of the record.
    pub(crate) purl: String,
    /// The uuid of the hosted patch the lockfiles wire for the release.
    pub(crate) wired: String,
    /// The installed copy that was left as it is.
    pub(crate) path: String,
}

impl SupersededRecord {
    /// What happened, without the purl.
    fn reason(&self) -> String {
        format!(
            "the recorded patch is superseded by the lockfile-wired hosted patch {}; left the \
             installed copy at {} as the lockfile installs it",
            self.wired, self.path
        )
    }

    /// The record's `skipped` event (`errorCode: "patch_superseded"`).
    pub(crate) fn event(&self) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone())
            .with_reason(PATCH_SUPERSEDED, self.reason())
    }

    /// `<purl>: <reason>`, the text of the warning.
    pub(crate) fn detail(&self) -> String {
        warning_detail(&self.purl, &self.reason())
    }

    pub(crate) fn warning(&self) -> RunWarning {
        RunWarning::new(PATCH_SUPERSEDED, self.detail())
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
    if manifest.patches.is_empty() || pins.is_empty() {
        return HashMap::new();
    }
    let pins = by_release(pins.iter().map(|pin| (&pin.purl, &pin.uuid)));
    manifest
        .patches
        .iter()
        .filter_map(|(purl, record)| {
            wired_in_place_of(purl, &record.uuid, &pins).map(|wired| (purl.clone(), wired))
        })
        .collect()
}

/// Keep UUIDs in lockfile order. Borrow them for a single manifest pass
/// or move them out of the inventory for repeated checks during apply.
type PinsByRelease<U> = HashMap<PurlKey, Vec<U>>;

fn by_release<P: AsRef<str>, U>(pins: impl IntoIterator<Item = (P, U)>) -> PinsByRelease<U> {
    let mut index = PinsByRelease::new();
    for (purl, uuid) in pins {
        let key = PurlKey::new(purl.as_ref());
        index.entry(key).or_default().push(uuid);
    }
    index
}

/// The hosted uuid `pins` wire in place of the record `purl` of patch
/// `uuid`: the first pin of the same package release, when none of them
/// carries `uuid`.
fn wired_in_place_of(
    purl: &str,
    uuid: &str,
    pins: &PinsByRelease<impl AsRef<str>>,
) -> Option<String> {
    let same = pins.get(&PurlKey::new(purl))?;
    let first = same.first()?;
    (!same.iter().any(|pin| pin.as_ref() == uuid)).then(|| first.as_ref().to_owned())
}

/// The text of the warning of the record `purl` skipped for `reason` (its
/// event's): a caller that has the event can tell the warning repeats it.
pub(crate) fn warning_detail(purl: &str, reason: &str) -> String {
    format!("{}: {reason}", normalize_purl(purl))
}

/// Whether the copy at `dir` holds another build of the release than the
/// two `files` describe: every file of the record is there and readable,
/// and at least one holds content that is neither its original nor its
/// patched bytes. A copy that lacks a file is not such a build (the
/// failure names the file), and neither is one whose files are all at
/// their original or patched bytes.
pub(crate) async fn holds_another_build(
    dir: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    let mut other = false;
    for (name, info) in files {
        match verify_file_patch(dir, name, info).await.status {
            VerifyStatus::Ready | VerifyStatus::AlreadyPatched => {}
            VerifyStatus::HashMismatch => other = true,
            VerifyStatus::NotFound | VerifyStatus::UnreadableMode => return false,
        }
    }
    other
}

/// [`holds_another_build`] for a copy that matches no release variant of
/// its base: whether it is another build of some record of `records` (the
/// base's variants, key and files). A copy that lacks a file of every
/// record, or differs from none, is not: the first is some other
/// distribution of the release or a damaged copy, and its failure stands.
pub(crate) async fn unmatched_copy_holds_another_build(
    dir: &Path,
    records: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> bool {
    for (_, files) in records {
        if holds_another_build(dir, files).await {
            return true;
        }
    }
    false
}

/// What to do about a copy a superseded record still applies to when the
/// record's patch files could not be had: the sentence after its error.
/// `wired` is the hosted patch the lockfiles install in its place.
pub(crate) fn without_files_remedy(wired: &str) -> String {
    format!(
        "The lockfile wires the hosted patch {wired} for this package: installing the \
         project's packages again replaces a copy the lockfile installs, and `socket-patch \
         repair` downloads the recorded patch's files for any other"
    )
}

/// Whether `result` failed in verification, before anything was written.
pub(crate) fn failed_unwritten(result: &ApplyResult) -> bool {
    !result.success && result.files_patched.is_empty()
}

/// The manifest's superseded records, read from the project's lockfiles
/// the first time a failure, or a record with no patch file, asks. A run
/// with neither reads no lockfile for it.
pub(crate) struct Superseded<'a> {
    common: &'a GlobalArgs,
    /// The hosted pins the project's lockfiles install, once read.
    pins: Option<PinsByRelease<String>>,
}

impl<'a> Superseded<'a> {
    pub(crate) fn new(common: &'a GlobalArgs) -> Self {
        Self { common, pins: None }
    }

    async fn pins(&mut self) -> &PinsByRelease<String> {
        if self.pins.is_none() {
            // A global run targets no project, so it asks no lockfile.
            let pins = if crate::commands::project_state_in_scope(self.common) {
                Box::pin(crate::commands::hosted_inventory(
                    self.common,
                    &self.common.project_root(),
                ))
                .await
                // Only what a lock installs: leftover wiring that no lock
                // installs any more (`stale`) supersedes nothing.
                .pins
            } else {
                Vec::new()
            };
            self.pins = Some(by_release(pins.into_iter().map(|pin| (pin.purl, pin.uuid))));
        }
        self.pins.as_ref().expect("set above")
    }

    /// The records of `keys` (manifest keys) that a hosted pin superseded,
    /// each with the uuid wired in its place. Never a Maven record, and
    /// nothing in a global run. No lockfile is read for no key.
    pub(crate) async fn among(
        &mut self,
        manifest: &PatchManifest,
        keys: &[&str],
    ) -> HashMap<String, String> {
        let mut keys = keys
            .iter()
            .copied()
            .filter(|key| Ecosystem::from_purl(key) != Some(Ecosystem::Maven))
            .peekable();
        if keys.peek().is_none() {
            return HashMap::new();
        }
        let pins = self.pins().await;
        keys.filter_map(|key| {
            let record = manifest.patches.get(key)?;
            wired_in_place_of(key, &record.uuid, pins).map(|wired| (key.to_string(), wired))
        })
        .collect()
    }

    /// The skip of each of `keys` (records of `manifest`, one release's)
    /// when a hosted pin superseded all of them, with the copy at `path`
    /// they were left on. Empty when some record is not superseded, so a
    /// copy no superseding patch fully explains keeps its failure. Always
    /// empty for a Maven record.
    pub(crate) async fn records_of(
        &mut self,
        manifest: &PatchManifest,
        keys: &[&str],
        path: &Path,
    ) -> Vec<SupersededRecord> {
        let maven = |key: &&str| Ecosystem::from_purl(key) == Some(Ecosystem::Maven);
        if keys.is_empty() || keys.iter().any(maven) {
            return Vec::new();
        }
        let pins = self.pins().await;
        let mut records = Vec::with_capacity(keys.len());
        for &key in keys {
            let Some(wired) = manifest
                .patches
                .get(key)
                .and_then(|record| wired_in_place_of(key, &record.uuid, pins))
            else {
                return Vec::new();
            };
            records.push(SupersededRecord {
                purl: key.to_string(),
                wired,
                path: path.display().to_string(),
            });
        }
        records.sort_by(|a, b| a.purl.cmp(&b.purl));
        records.dedup();
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as hash;

    #[test]
    fn the_event_and_warning_name_the_wired_patch_and_the_copy() {
        let record = SupersededRecord {
            purl: "pkg:gem/rack@3.1.0?platform=ruby".to_string(),
            wired: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            path: "vendor/bundle/ruby/3.4.0/gems/rack-3.1.0".to_string(),
        };
        let event = serde_json::to_value(record.event()).unwrap();
        assert_eq!(event["action"], "skipped");
        assert_eq!(event["errorCode"], PATCH_SUPERSEDED);
        assert_eq!(
            event["reason"],
            "the recorded patch is superseded by the lockfile-wired hosted patch \
             bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb; left the installed copy at \
             vendor/bundle/ruby/3.4.0/gems/rack-3.1.0 as the lockfile installs it"
        );
        let warning = record.warning();
        assert_eq!(warning.code, PATCH_SUPERSEDED);
        assert!(warning
            .detail
            .starts_with("pkg:gem/rack@3.1.0?platform=ruby: the recorded patch is superseded"));
    }

    /// A pin of the release at another patch is wired in place of the
    /// record, whatever qualifier the record's purl carries; a pin of the
    /// record's own patch, of another release or of none is not.
    #[test]
    fn a_pin_of_the_release_at_another_patch_is_wired_in_place() {
        let pins = by_release([
            ("pkg:gem/rack@3.1.0", "bbbb"),
            ("pkg:gem/rack@3.1.0", "cccc"),
        ]);
        let wired = |purl: &str, uuid: &str| wired_in_place_of(purl, uuid, &pins);
        assert_eq!(wired("pkg:gem/rack@3.1.0", "aaaa").as_deref(), Some("bbbb"));
        assert_eq!(
            wired("pkg:gem/rack@3.1.0?platform=ruby", "aaaa").as_deref(),
            Some("bbbb")
        );
        assert_eq!(wired("pkg:gem/rack@3.1.0", "cccc"), None, "its own patch");
        assert_eq!(wired("pkg:gem/rack@3.1.1", "aaaa"), None, "another release");
        let empty = PinsByRelease::<String>::new();
        assert_eq!(
            wired_in_place_of("pkg:gem/rack@3.1.0", "aaaa", &empty),
            None
        );
    }

    #[test]
    fn release_lookup_keeps_pin_order_and_checks_every_spelling() {
        let pins = by_release([
            ("pkg:npm/widget@2.0.0", "elsewhere"),
            ("pkg:npm/%77idget@1.0.0?artifact_id=first", "zzzz"),
            ("pkg:npm/widget@1.0.0", "aaaa"),
        ]);
        let wired = |uuid| wired_in_place_of("pkg:npm/widget@1.0.0?x=y", uuid, &pins);
        assert_eq!(wired("elsewhere").as_deref(), Some("zzzz"));
        assert_eq!(wired("aaaa"), None);
        assert_eq!(wired("zzzz"), None);
        assert_eq!(wired("AAAA").as_deref(), Some("zzzz"));
    }

    #[tokio::test]
    async fn a_copy_is_skipped_only_when_every_variant_is_superseded() {
        use socket_patch_core::manifest::schema::PatchRecord;

        let common = GlobalArgs::default();
        let mut superseded = Superseded::new(&common);
        let release = "pkg:gem/rack@3.1.0";
        let ruby = "pkg:gem/rack@3.1.0?platform=ruby";
        let java = "pkg:gem/rack@3.1.0?platform=java";
        let keys = [ruby, java];
        let mut manifest = PatchManifest::new();
        for (key, uuid) in [(ruby, "old"), (java, "current")] {
            manifest.patches.insert(
                key.into(),
                PatchRecord {
                    uuid: uuid.into(),
                    exported_at: String::new(),
                    files: HashMap::new(),
                    vulnerabilities: HashMap::new(),
                    description: String::new(),
                    license: String::new(),
                    tier: String::new(),
                },
            );
        }
        let path = Path::new("gems/rack-3.1.0");
        superseded.pins = Some(by_release([(release, "current".to_string())]));
        assert!(superseded
            .records_of(&manifest, &keys, path)
            .await
            .is_empty());

        superseded.pins = Some(by_release([(release, "new".to_string())]));
        let skipped = superseded.records_of(&manifest, &keys, path).await;
        assert_eq!(
            skipped.iter().map(|r| r.purl.as_str()).collect::<Vec<_>>(),
            [java, ruby]
        );
        assert!(skipped.iter().all(|r| r.wired == "new"));
    }

    #[test]
    fn the_remedy_ends_an_error_and_names_the_wired_patch() {
        let remedy = without_files_remedy("bbbb");
        assert!(remedy.starts_with("The lockfile wires the hosted patch bbbb "));
        assert!(remedy.contains("`socket-patch repair`"));
    }

    fn info(before: &[u8], after: &[u8]) -> PatchFileInfo {
        PatchFileInfo {
            before_hash: hash(before),
            after_hash: hash(after),
            mode: None,
        }
    }

    /// Another build: every file present, one of them neither side. Not
    /// one: all files at a side of the record, or a file missing.
    #[tokio::test]
    async fn another_build_has_every_file_and_one_with_other_content() {
        let dir = tempfile::tempdir().unwrap();
        let files: HashMap<String, PatchFileInfo> = [
            ("package/a.js".to_string(), info(b"a0\n", b"a1\n")),
            ("package/b.js".to_string(), info(b"b0\n", b"b1\n")),
        ]
        .into();
        let write = |a: Option<&[u8]>, b: Option<&[u8]>| {
            for (name, bytes) in [("a.js", a), ("b.js", b)] {
                let path = dir.path().join(name);
                match bytes {
                    Some(bytes) => std::fs::write(path, bytes).unwrap(),
                    None => {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        };

        // The other patch changed one file of the two.
        write(Some(b"a0\n"), Some(b"other\n"));
        assert!(holds_another_build(dir.path(), &files).await);
        write(Some(b"other\n"), Some(b"other\n"));
        assert!(holds_another_build(dir.path(), &files).await);

        write(Some(b"a0\n"), Some(b"b0\n"));
        assert!(!holds_another_build(dir.path(), &files).await, "original");
        write(Some(b"a1\n"), Some(b"b1\n"));
        assert!(!holds_another_build(dir.path(), &files).await, "patched");
        write(Some(b"other\n"), None);
        assert!(
            !holds_another_build(dir.path(), &files).await,
            "a file is missing"
        );
    }
}
