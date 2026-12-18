//! Hosted mode's withdrawn-pin sweep: a lockfile pin whose patch the
//! server no longer serves is restored to its upstream registry entry.
//!
//! A hosted pin points the lockfile at the patch server's copy of one
//! patch uuid. Once that patch is unpublished the server stops serving it
//! (the download answers 410), so every fresh install of the pinned
//! lockfile fails. The rewrite never notices on its own: a withdrawn patch
//! drops out of the search results, so nothing selects it and its pin is
//! left as is.
//!
//! Before the rewrite, `scan --mode hosted` asks the reference endpoint
//! about every uuid the lockfiles pin for a package this run covered. A pin
//! whose uuid comes back `withdrawn` (unpublished) or `not_found` (no such
//! patch) is restored upstream, the way `rollback` restores it
//! ([`crate::commands::hosted_unwind::run_hosted_leg`]). If the package has
//! a replacement patch on offer, the rewrite that follows pins the
//! replacement, so the net effect is an update. Otherwise the package goes
//! back to the registry's unpatched copy.
//!
//! Only those two explicit statuses unpin. A pin that is merely missing
//! from the search results is kept: that is also what a failed search
//! batch, a fallback to the free-only public proxy, or a lapsed paid
//! entitlement looks like. A `forbidden`, `pending_build` or `build_failed`
//! answer keeps the pin too. If the reference lookup fails (the patch API
//! is down, say), every pin is kept and the run warns.
//!
//! The settled answers are kept ([`WithdrawnSweep::take_references`]): on
//! a rescan the redirect selects the same uuids the lockfiles pin, and asks
//! the endpoint only about the ones the sweep has no answer for.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use socket_patch_core::api::client::ApiClient;
use socket_patch_core::api::types::PackageVendorResult;
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::utils::purl_key::PurlKey;

use crate::args::GlobalArgs;
use crate::commands::agent_download::tag_mode;
use crate::json_envelope::{Envelope, PatchAction, PatchEvent, RunWarning};

/// `reason` code on the `rolledBack` event of a pin the sweep restored.
pub(super) const PATCH_WITHDRAWN: &str = "patch_withdrawn";

/// `reason` code on the `rolledBack` event of an entry that the sweep took
/// out of the block in the `MODULE.bazel` of a Bazel workspace because no
/// pinned rules_jvm_external hub fetches its jar any more
/// ([`socket_patch_core::bazel::maven::HubJars::stale`]), and what a
/// message says of such a patch.
pub(super) const MAVEN_BAZEL_ENTRY_STALE: &str = "maven_bazel_entry_stale";
const STALE: &str = "is for a jar that no pinned rules_jvm_external hub of the Bazel workspace \
                     fetches any more, so Bazel stops at its entry in MODULE.bazel";

/// Warning: a withdrawn pin could not be restored upstream (the restore
/// refused it, the restored files could not be written, or the apply lock
/// was held). The pin is unchanged; the detail names the remedy. The one
/// exception stops the run instead ([`WithdrawnSweep::half_restored`]).
pub(super) const REDIRECT_WITHDRAWN_RESTORE_FAILED: &str = "redirect_withdrawn_restore_failed";

/// Warning: the reference lookup for the pinned uuids failed, so the run
/// could not tell whether any pin was withdrawn. Every pin is kept.
pub(super) const REDIRECT_WITHDRAWN_CHECK_FAILED: &str = "redirect_withdrawn_check_failed";

/// Whether a reference `status` means the pinned patch is gone for good.
/// `build_failed` keeps the pin (the vendor fetch reads it as unavailable):
/// a failed build can be rebuilt.
fn is_gone(status: &str) -> bool {
    matches!(status, "withdrawn" | "not_found")
}

/// What the sweep did, for the `--json` envelope. Human output is printed
/// as the sweep runs.
#[derive(Debug, Default)]
pub(super) struct WithdrawnSweep {
    /// `rolledBack` (`verified` on a dry run) per restored pin.
    events: Vec<PatchEvent>,
    warnings: Vec<RunWarning>,
    /// The reference endpoint's answers, when the lookup succeeded.
    references: Option<KnownReferences>,
    /// See [`Self::half_restored`].
    half_restored: Option<String>,
}

/// Reference answers the sweep already has, for the redirect to reuse.
/// Only settled answers are kept: a `pending_build` (or any status this
/// build does not know) may have changed by the time the redirect runs, and
/// a uuid the response left out (a 404 chunk answers nothing) is asked
/// again rather than read as `not_found`.
#[derive(Debug, Default)]
pub(crate) struct KnownReferences(HashMap<String, PackageVendorResult>);

impl KnownReferences {
    /// The settled answers in `results` for the uuids in `asked` (an
    /// answer the request did not ask for is not trusted).
    fn settled(asked: &[String], mut results: HashMap<String, PackageVendorResult>) -> Self {
        results.retain(|uuid, r| {
            asked.contains(uuid)
                && matches!(
                    r.status.as_str(),
                    "granted" | "reused" | "withdrawn" | "not_found" | "forbidden"
                )
        });
        KnownReferences(results)
    }

    /// `known`, with the settled answers of `results` (a reference
    /// response, by the uuid asked about) added: the references a scan read
    /// to settle the patches of platform-locked gems. `None` when neither
    /// holds an answer.
    pub(crate) fn with(
        known: Option<Self>,
        results: HashMap<String, PackageVendorResult>,
    ) -> Option<Self> {
        let asked: Vec<String> = results.keys().cloned().collect();
        let mut answers = Self::settled(&asked, results).0;
        if let Some(known) = known {
            answers.extend(known.0);
        }
        (!answers.is_empty()).then_some(KnownReferences(answers))
    }

    /// The uuids in `uuids` with no known answer.
    pub(crate) fn unknown(&self, uuids: &[String]) -> Vec<String> {
        uuids
            .iter()
            .filter(|uuid| !self.0.contains_key(*uuid))
            .cloned()
            .collect()
    }

    /// The known answers, keyed by uuid as the reference fetch returns them.
    pub(crate) fn into_answers(self) -> HashMap<String, PackageVendorResult> {
        self.0
    }
}

impl WithdrawnSweep {
    /// The reference answers the sweep fetched, for the redirect to reuse.
    pub(super) fn take_references(&mut self) -> Option<KnownReferences> {
        self.references.take()
    }

    /// Why the run must stop before the rewrite, if it must: writing the
    /// restored files failed part-way and not every file already written
    /// could be put back, so the lockfiles are neither pinned nor restored.
    /// The reason names each such file and the state it is in.
    pub(super) fn half_restored(&self) -> Option<&str> {
        self.half_restored.as_deref()
    }

    /// Fold the outcome into the scan envelope.
    pub(super) fn record_into(self, env: &mut Envelope) {
        for event in self.events {
            env.record(event);
        }
        env.warnings.extend(self.warnings);
    }

    fn warn(&mut self, common: &GlobalArgs, code: &str, detail: String) {
        // Warnings print even under --silent: a kept withdrawn pin breaks
        // the next fresh install.
        if !common.json {
            eprintln!("Warning: {detail}");
        }
        self.warnings.push(RunWarning::new(code, detail));
    }
}

/// The pins in `pins` whose package this run covered (`covered`: the purls
/// it queried), matched by release identity, so a qualified or
/// percent-encoded spelling still names its pin.
pub(super) fn pins_in_scope(
    pins: &[HostedPin],
    covered: impl IntoIterator<Item = impl AsRef<str>>,
) -> Vec<HostedPin> {
    let covered: BTreeSet<PurlKey> = covered
        .into_iter()
        .map(|p| PurlKey::new(p.as_ref()))
        .collect();
    pins.iter()
        .filter(|pin| covered.contains(&PurlKey::new(&pin.purl)))
        .cloned()
        .collect()
}

/// A pin the sweep restores, the `reason` code of its event, and what is
/// said of its patch.
type Gone = (HostedPin, &'static str, String);

/// The pins of `pins` whose patch the reference endpoint says is gone for
/// good. A lookup that fails is a warning of `out`, and keeps every pin.
async fn withdrawn(
    common: &GlobalArgs,
    api_client: &ApiClient,
    pins: &[HostedPin],
    out: &mut WithdrawnSweep,
) -> Vec<Gone> {
    if pins.is_empty() {
        return Vec::new();
    }
    let uuids: Vec<String> = pins
        .iter()
        .map(|pin| pin.uuid.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // A network round trip between the lookup and the patch records.
    let asked = crate::ui::busy(
        common,
        format!(
            "Checking {}",
            crate::ui::plural(uuids.len(), "hosted patch", "hosted patches")
        ),
        api_client.fetch_registry_references(&uuids),
    )
    .await;
    let references = match asked {
        Ok(references) => references,
        Err(e) => {
            out.warn(
                common,
                REDIRECT_WITHDRAWN_CHECK_FAILED,
                format!(
                    "could not check whether the hosted patches pinned in the lockfiles are \
                     still published ({e}); every pin was kept, re-run to check again"
                ),
            );
            return Vec::new();
        }
    };
    // A uuid the response leaves out is not known to be gone: kept.
    let gone = pins
        .iter()
        .filter_map(|pin| {
            let status = &references.get(&pin.uuid)?.status;
            let why = format!("is no longer published ({status})");
            is_gone(status).then(|| (pin.clone(), PATCH_WITHDRAWN, why))
        })
        .collect();
    out.references = Some(KnownReferences::settled(&uuids, references));
    gone
}

/// `gone` and the pins of `stale` after it. A stale pin whose patch is
/// withdrawn too is in `gone` already, with every file that holds it: it
/// is restored, and reported, once.
fn with_stale(mut gone: Vec<Gone>, stale: &[HostedPin]) -> Vec<Gone> {
    let known = |pin: &&HostedPin| {
        let same = |(gone, ..): &Gone| (&gone.purl, &gone.uuid) == (&pin.purl, &pin.uuid);
        !gone.iter().any(same)
    };
    let stale: Vec<_> = stale.iter().filter(known).cloned().collect();
    gone.extend(
        stale
            .into_iter()
            .map(|pin| (pin, MAVEN_BAZEL_ENTRY_STALE, STALE.to_string())),
    );
    gone
}

/// Check `pins` against the reference endpoint and restore the withdrawn
/// ones upstream (see the module docs), and with them the pins of `stale`,
/// which are asked about nowhere: the entries of a Bazel workspace's block
/// that the build stops at. A wet restore runs under the apply lock,
/// released before the hosted rewrite takes it again.
///
/// `scanned_dirs` are the project directories the same scan covers. A
/// withdrawn patch is withdrawn in each of them, and each one's own sweep
/// takes it out of its manifest, before this sweep or after it. So a gem
/// whose patch source is in a manifest one of them owns (a nested Bundler
/// project that loads the root `Gemfile`) is restored here too, where the
/// unwind otherwise leaves it to that project (#2907): the scan's order is
/// the patch budget's, and a pin left here would stay on a patch the
/// server no longer serves until the next scan.
pub(super) async fn sweep(
    common: &GlobalArgs,
    api_client: &ApiClient,
    pins: &[HostedPin],
    stale: &[HostedPin],
    scanned_dirs: &[std::path::PathBuf],
) -> WithdrawnSweep {
    let mut out = WithdrawnSweep::default();
    let gone = withdrawn(common, api_client, pins, &mut out).await;
    let gone = with_stale(gone, stale);
    if gone.is_empty() {
        return out;
    }

    if !common.json && !common.silent {
        for (pin, _, why) in &gone {
            eprintln!(
                "Note: patch {} for {} {why}; restoring its upstream registry entry",
                pin.uuid, pin.purl
            );
        }
    }

    let _lock = if common.dry_run {
        None
    } else {
        let socket_dir = common.socket_dir();
        let timeout = Duration::from_secs(common.lock_timeout.unwrap_or(0));
        match crate::commands::lock_cli::acquire_with_status(&socket_dir, timeout, common.dry_run) {
            Ok(guard) => {
                // Stderr has it from the acquire; this is the envelope's.
                out.warnings
                    .extend(crate::commands::lock_cli::commit_recovery_warning(&guard));
                Some(guard)
            }
            Err(err) => {
                let (_, message) = crate::commands::lock_cli::lock_skip_reason(&err, timeout);
                for (pin, _, why) in &gone {
                    out.warn(
                        common,
                        REDIRECT_WITHDRAWN_RESTORE_FAILED,
                        format!(
                            "{} is pinned to patch {}, which {why}, but it was not restored: \
                             {message}; re-run, or run `socket-patch rollback {}`",
                            pin.purl,
                            pin.uuid,
                            crate::ui::shell_word(&pin.purl)
                        ),
                    );
                }
                return out;
            }
        }
    };

    let to_restore: Vec<HostedPin> = gone.iter().map(|(pin, ..)| pin.clone()).collect();
    // The scan's own client, for a patch record the gem leg may need.
    let run_client = crate::args::RunApiClient::new_with(Some(api_client.clone()));
    let leg = crate::commands::hosted_unwind::run_hosted_leg_after(
        common,
        &to_restore,
        &run_client,
        scanned_dirs,
    )
    .await;
    out.half_restored = leg.half_applied().map(str::to_string);

    let action = if common.dry_run {
        PatchAction::Verified
    } else {
        PatchAction::RolledBack
    };
    for (pin, code, why) in &gone {
        if !leg.reverted.iter().any(|p| p == &pin.purl) {
            continue;
        }
        let verb = if common.dry_run {
            "would be restored"
        } else {
            "was restored"
        };
        out.events.push(tag_mode(
            PatchEvent::new(action, pin.purl.as_str())
                .with_uuid(pin.uuid.as_str())
                .with_reason(
                    *code,
                    format!(
                        "patch {} {why}; the pin {verb} to the upstream registry entry",
                        pin.uuid
                    ),
                ),
            Some("hosted"),
        ));
    }
    // `run_hosted_leg` already printed each failure to stderr.
    for (key, why) in &leg.failed {
        // A write failure is no one pin's: the restore is all or nothing,
        // so it kept every pin that was not refused on its own.
        let subject = if key == crate::commands::hosted_unwind::WRITE_FAILURE_KEY {
            gone.iter()
                .map(|(pin, ..)| pin.purl.as_str())
                .filter(|purl| !leg.failed.iter().any(|(refused, _)| refused == purl))
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            key.clone()
        };
        out.warnings.push(RunWarning::new(
            REDIRECT_WITHDRAWN_RESTORE_FAILED,
            format!("{subject}: {why}"),
        ));
    }
    for (code, detail) in leg.warnings {
        if !common.json && !common.silent {
            eprintln!("Warning: {detail}");
        }
        out.warnings.push(RunWarning::new(code, detail));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(purl: &str, uuid: &str) -> HostedPin {
        HostedPin {
            purl: purl.to_string(),
            uuid: uuid.to_string(),
            files: vec!["package-lock.json".to_string()],
        }
    }

    #[test]
    fn only_withdrawn_and_not_found_are_gone() {
        assert!(is_gone("withdrawn"));
        assert!(is_gone("not_found"));
        for kept in [
            "granted",
            "reused",
            "pending_build",
            "build_failed",
            "forbidden",
            "",
        ] {
            assert!(!is_gone(kept), "{kept} must keep the pin");
        }
    }

    #[test]
    fn scope_matches_by_release_identity() {
        let pins = vec![
            pin("pkg:npm/@scope/a@1.0.0", "u1"),
            pin("pkg:npm/b@2.0.0", "u2"),
        ];
        let in_scope = pins_in_scope(&pins, ["pkg:npm/%40scope/a@1.0.0"]);
        assert_eq!(in_scope, vec![pins[0].clone()]);
    }

    #[test]
    fn uncovered_pins_are_out_of_scope() {
        let pins = vec![pin("pkg:npm/b@2.0.0", "u2")];
        assert!(pins_in_scope(&pins, ["pkg:npm/b@2.0.1"]).is_empty());
        assert!(pins_in_scope(&pins, Vec::<String>::new()).is_empty());
    }

    #[test]
    fn a_stale_pin_that_is_withdrawn_too_is_taken_once() {
        let both = HostedPin {
            files: vec!["MODULE.bazel".to_string(), "pom.xml".to_string()],
            ..pin("pkg:maven/g/a@1.0", "u1")
        };
        let stale = [
            pin("pkg:maven/g/a@1.0", "u1"),
            pin("pkg:maven/g/b@2.0", "u2"),
        ];
        let gone = vec![(both.clone(), PATCH_WITHDRAWN, "is gone".to_string())];
        let taken: Vec<_> = with_stale(gone, &stale)
            .into_iter()
            .map(|(pin, code, _)| (pin, code))
            .collect();
        let expected = [
            (both, PATCH_WITHDRAWN),
            (stale[1].clone(), MAVEN_BAZEL_ENTRY_STALE),
        ];
        assert_eq!(taken, expected);
    }

    #[test]
    fn only_settled_answers_are_known() {
        let answer = |status: &str| -> PackageVendorResult {
            serde_json::from_value(serde_json::json!({ "status": status })).unwrap()
        };
        // `left-out`: the response did not answer it (a 404 chunk, say).
        let uuids = ["granted", "withdrawn", "building", "failed", "left-out"].map(String::from);
        let known = KnownReferences::settled(
            &uuids,
            HashMap::from([
                ("granted".to_string(), answer("granted")),
                ("withdrawn".to_string(), answer("withdrawn")),
                ("building".to_string(), answer("pending_build")),
                ("failed".to_string(), answer("build_failed")),
                // Not asked for: dropped.
                ("unasked".to_string(), answer("granted")),
            ]),
        );
        assert_eq!(known.unknown(&uuids), ["building", "failed", "left-out"]);
        assert_eq!(known.unknown(&["unasked".to_string()]), ["unasked"]);
        let mut answers: Vec<_> = known.into_answers().into_keys().collect();
        answers.sort();
        assert_eq!(answers, ["granted", "withdrawn"]);
    }
}
