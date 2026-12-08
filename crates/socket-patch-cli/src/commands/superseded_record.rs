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
//! Only a failure the superseding patch explains is skipped: the copy
//! holds content that is neither side of the record, and nothing was
//! written to it. A copy the record still applies to (its original bytes,
//! where the install has not caught up with the lockfile) is patched as
//! before, and every other failure stands.

use std::collections::HashMap;

use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::patch::apply::{ApplyFailureCause, ApplyResult};
use socket_patch_core::utils::purl::{normalize_purl, strip_purl_qualifiers};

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
    /// The installed copy that was left as it is, where the run knows it.
    pub(crate) path: Option<String>,
}

impl SupersededRecord {
    /// What happened, without the purl.
    fn reason(&self) -> String {
        let left = match &self.path {
            Some(path) => format!("left the installed copy at {path} as the lockfile installs it"),
            None => "the installed copy is the lockfile's to install".to_string(),
        };
        format!(
            "the recorded patch is superseded by the lockfile-wired hosted patch {}; {left}",
            self.wired
        )
    }

    /// The record's `skipped` event (`errorCode: "patch_superseded"`).
    pub(crate) fn event(&self) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone())
            .with_reason(PATCH_SUPERSEDED, self.reason())
    }

    /// `<purl>: <reason>`, the text of the warning.
    pub(crate) fn detail(&self) -> String {
        format!("{}: {}", normalize_purl(&self.purl), self.reason())
    }

    pub(crate) fn warning(&self) -> RunWarning {
        RunWarning::new(PATCH_SUPERSEDED, self.detail())
    }
}

/// Whether `result` is a failure a superseding patch's build explains:
/// verification stopped at a file whose content is neither side of the
/// record, before anything was written.
pub(crate) fn explained_failure(result: &ApplyResult) -> bool {
    !result.success
        && result.files_patched.is_empty()
        && result.failure_cause() == Some(ApplyFailureCause::HashMismatch)
}

/// The manifest's superseded records, read from the project's lockfiles
/// the first time a failure asks. A run with no such failure reads no
/// lockfile for it.
pub(crate) struct Superseded<'a> {
    common: &'a GlobalArgs,
    /// Manifest key -> the hosted uuid wired in its place.
    wired: Option<HashMap<String, String>>,
}

impl<'a> Superseded<'a> {
    pub(crate) fn new(common: &'a GlobalArgs) -> Self {
        Self {
            common,
            wired: None,
        }
    }

    async fn wired(&mut self, manifest: &PatchManifest) -> &HashMap<String, String> {
        if self.wired.is_none() {
            // A global run targets no project, so it asks no lockfile.
            let wired = if crate::commands::project_state_in_scope(self.common) {
                let pins = Box::pin(crate::commands::hosted_inventory(
                    self.common,
                    &self.common.project_root(),
                ))
                .await
                .unwindable();
                super::rollback::superseded_by_hosted(manifest, &pins)
            } else {
                HashMap::new()
            };
            self.wired = Some(wired);
        }
        self.wired.as_ref().expect("set above")
    }

    /// The skip of each of `keys` (records of `manifest`, one release's)
    /// when a hosted pin superseded all of them, with the copy at `path`
    /// they were left on. Empty when some record is not superseded, so a
    /// copy no superseding patch fully explains keeps its failure.
    pub(crate) async fn records_of(
        &mut self,
        manifest: &PatchManifest,
        keys: &[&str],
        path: Option<&str>,
    ) -> Vec<SupersededRecord> {
        if keys.is_empty() {
            return Vec::new();
        }
        let wired = self.wired(manifest).await;
        if !keys.iter().all(|key| wired.contains_key(*key)) {
            return Vec::new();
        }
        let mut records: Vec<SupersededRecord> = keys
            .iter()
            .map(|key| SupersededRecord {
                purl: (*key).to_string(),
                wired: wired[*key].clone(),
                path: path.map(str::to_string),
            })
            .collect();
        records.sort_by(|a, b| a.purl.cmp(&b.purl));
        records.dedup();
        records
    }

    /// [`Superseded::records_of`] for the purl an `apply --check` failure
    /// names: a manifest key, or the base purl that stands for every
    /// release variant the manifest records of it.
    pub(crate) async fn records_of_purl(
        &mut self,
        manifest: &PatchManifest,
        purl: &str,
    ) -> Vec<SupersededRecord> {
        let keys: Vec<&str> = if manifest.patches.contains_key(purl) {
            vec![purl]
        } else {
            manifest
                .patches
                .keys()
                .filter(|key| strip_purl_qualifiers(key) == purl)
                .map(String::as_str)
                .collect()
        };
        self.records_of(manifest, &keys, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: Option<&str>) -> SupersededRecord {
        SupersededRecord {
            purl: "pkg:gem/rack@3.1.0?platform=ruby".to_string(),
            wired: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            path: path.map(str::to_string),
        }
    }

    #[test]
    fn the_event_and_warning_name_the_wired_patch_and_the_copy() {
        let record = record(Some("vendor/bundle/ruby/3.4.0/gems/rack-3.1.0"));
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

    #[test]
    fn a_check_names_no_copy() {
        assert_eq!(
            record(None).detail(),
            "pkg:gem/rack@3.1.0?platform=ruby: the recorded patch is superseded by the \
             lockfile-wired hosted patch bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb; the installed \
             copy is the lockfile's to install"
        );
    }

    fn failed(cause: ApplyFailureCause, patched: &[&str]) -> ApplyResult {
        ApplyResult {
            package_key: "pkg:npm/left-pad@1.3.0".to_string(),
            package_path: "node_modules/left-pad".to_string(),
            success: false,
            files_verified: Vec::new(),
            files_patched: patched.iter().map(|f| f.to_string()).collect(),
            applied_via: HashMap::new(),
            error: Some("Cannot apply patch".to_string()),
            sidecar: None,
            cause: Some(cause),
        }
    }

    #[test]
    fn only_an_unwritten_hash_mismatch_is_explained() {
        assert!(explained_failure(&failed(
            ApplyFailureCause::HashMismatch,
            &[]
        )));
        assert!(!explained_failure(&failed(
            ApplyFailureCause::HashMismatch,
            &["package/index.js"]
        )));
        for cause in [
            ApplyFailureCause::FileNotFound,
            ApplyFailureCause::BlobMissing,
            ApplyFailureCause::WriteFailed,
            ApplyFailureCause::Unclassified,
        ] {
            assert!(!explained_failure(&failed(cause, &[])), "{cause:?}");
        }
        let mut applied = failed(ApplyFailureCause::HashMismatch, &[]);
        applied.success = true;
        applied.cause = None;
        assert!(!explained_failure(&applied));
    }
}
