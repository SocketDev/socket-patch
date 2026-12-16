//! The hosted unwind leg: restore in-scope hosted pins to their default
//! upstream registry entries. A helper module, not a command: `rollback`,
//! `remove`, scan's withdrawn-patch restore and `vendor` (a pre-v5
//! vendored-over-hosted revert) all run it without importing each other.

use socket_patch_core::patch::redirect::upstream::HostedPin;

use crate::args::{GlobalArgs, RunApiClient};

/// What the hosted leg did.
#[derive(Default)]
pub(crate) struct HostedLegOutcome {
    /// The pins restored (on a dry run: that would be). None when writing
    /// the restored files failed: that restore is all or nothing.
    pub(crate) reverted: Vec<String>,
    /// `(purl, why)` per refused pin, and `(WRITE_FAILURE_KEY, why)` when
    /// writing the restored files failed.
    pub(crate) failed: Vec<(String, String)>,
    pub(crate) warnings: Vec<(String, String)>,
    /// The files the leg changed (on a dry run: would change). After a
    /// write failure, only the ones it could not put back.
    pub(crate) edited_files: std::collections::BTreeSet<String>,
    /// The restored gems whose installed copies the leg brought back to the
    /// upstream gem (on a dry run: would), with none left on the patched
    /// build: they need no reinstall.
    pub(crate) refreshed_installs: std::collections::BTreeSet<String>,
}

/// The [`HostedLegOutcome::failed`] key of a failure that is not one pin's:
/// writing the restored files failed (rollback's artifact-level
/// `hosted_write_failed` event).
pub(crate) const WRITE_FAILURE_KEY: &str = "files";

impl HostedLegOutcome {
    /// Why the project is left half restored, if it is: writing the
    /// restored files failed part-way and not every file already written
    /// could be put back. The reason names each such file and its state.
    pub(crate) fn half_applied(&self) -> Option<&str> {
        if self.edited_files.is_empty() {
            return None;
        }
        self.failed
            .iter()
            .find(|(key, _)| key == WRITE_FAILURE_KEY)
            .map(|(_, why)| why.as_str())
    }
}

/// The patch-server origins that count as hosted, besides Socket's own:
/// the operator's `--patch-server-url` and the origin of their
/// `--patch-mirror-url` (discovery's allowlist).
pub(crate) fn patch_server_origins(common: &GlobalArgs) -> Vec<String> {
    patch_server_origins_of(
        common.patch_server_url.as_deref(),
        common.patch_mirror_url.as_deref(),
    )
}

/// [`patch_server_origins`] from the `--patch-server-url` and
/// `--patch-mirror-url` values themselves, for callers that carry them
/// outside a [`GlobalArgs`].
///
/// * `--patch-server-url` is listed as given, and holds its whole origin.
/// * The mirror is listed as a mirror's base
///   ([`socket_patch_core::origin::mirror_entry`]), which holds only what
///   is under that base: a mirrored reference is the patch server's own
///   path under it, and the rest of the mirror's host is not the mirror. A
///   base that does not parse ([`PatchMirror::parse`]) is not listed.
/// * With a mirror, the FIRST entry is always the patch server (the
///   operator's, else Socket's own): an upstream restore downloads from the
///   first entry, and what it downloads is not a patch the mirror was
///   checked for, nor something the run holds the mirror's credentials for.
pub(crate) fn patch_server_origins_of(
    patch_server_url: Option<&str>,
    patch_mirror_url: Option<&str>,
) -> Vec<String> {
    use socket_patch_core::patch::redirect::mirror::PatchMirror;
    fn given(url: Option<&str>) -> Option<&str> {
        url.map(str::trim).filter(|url| !url.is_empty())
    }
    let server = given(patch_server_url).map(str::to_string);
    let mirror = given(patch_mirror_url)
        .and_then(|url| PatchMirror::parse(url).ok())
        .map(|mirror| socket_patch_core::origin::mirror_entry(mirror.base()));
    match mirror {
        None => server.into_iter().collect(),
        Some(mirror) => vec![
            server.unwrap_or_else(|| {
                format!(
                    "https://{}",
                    socket_patch_core::origin::SOCKET_PATCH_SERVER_HOST
                )
            }),
            mirror,
        ],
    }
}

/// The gem leg of the unwind's installed-tree care (the "Gem stale-install
/// guard" section of CLI_CONTRACT.md, in the upstream direction): refresh
/// what [`crate::commands::gem_refresh::after_restore`] may. `resolved` is
/// the restore before its flush: the refresh reads the restored lock from
/// the staged text and runs while the project's files still hold the hosted
/// pins. A run stopped in it (a native gem compiles for minutes) therefore
/// leaves pins the next `rollback` or `remove` finds, and that run does the
/// refresh again; were the files restored first, the gem home would keep
/// the patched gems under a lock that no longer names them, with nothing
/// left to undo (#2500).
///
/// An installed copy with no archive in its gem home is judged by the
/// record of the patch its pin named (#2092), fetched through `api`.
/// `None` when the restore puts no gem back.
///
/// Only this leg refreshes, because only its callers leave the gem on its
/// upstream entry. A hosted → vendored takeover restores the pins itself
/// (`restore_upstream`, on its way to the `path:` source) and must stay
/// off this path: Bundler loads the vendored copy from then on, so the
/// installed one is an unused leftover that a refresh would only make
/// unpatched, at the cost of a registry download vendored mode never needs.
async fn refresh_restored_gems(
    common: &GlobalArgs,
    resolved: &socket_patch_core::patch::redirect::upstream::Resolved<'_>,
    api: &RunApiClient,
) -> Option<crate::commands::gem_refresh::RestoreRefresh> {
    // Each restored gem with the patches it was pinned to.
    let mut pins: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for pin in resolved
        .pins
        .iter()
        .filter(|pin| pin.purl.starts_with("pkg:gem/"))
    {
        pins.entry(pin.purl.clone())
            .or_default()
            .push(pin.uuid.clone());
    }
    if pins.is_empty() {
        return None;
    }
    Some(
        crate::commands::gem_refresh::after_restore(common, resolved.staged_text, &pins, api).await,
    )
}

/// The warning of a restore whose files could not be written after the
/// gem refresh had replaced installed copies with their upstream builds.
pub(crate) const GEM_REFRESHED_UNRESTORED: &str = "upstream_gem_refreshed_restore_unwritten";

/// The detail of [`GEM_REFRESHED_UNRESTORED`]. `half_applied` is the files
/// a failed flush left in their restored state; the run's error names each
/// of them, so this only stops short of saying that nothing was written.
fn unrestored_detail(half_applied: &[String]) -> String {
    const REMEDY: &str = "once the error above is dealt with, run the same command again to \
                          finish the restore, or run `socket-patch scan` to put the patched gems \
                          back";
    if half_applied.is_empty() {
        format!(
            "the restored Gemfile and lock were not written, and the gems this run already \
             replaced now hold their upstream builds while the project's files still pin the \
             patched ones: {REMEDY}"
        )
    } else {
        format!(
            "the restore was only partly written ({} left in the restored state, see the error \
             above), and the gems this run already replaced now hold their upstream builds: \
             {REMEDY}",
            half_applied.join(", ")
        )
    }
}

/// Report what [`refresh_restored_gems`] did. A human run prints what was
/// refreshed as progress lines and gets ONE warning for the gems still on
/// their patched build; `--json` carries a note per refreshed
/// materialization and a warning per stale one. An archive in Bundler's
/// cache dir the refresh replaced no longer needs the restore's own
/// `upstream_gem_stale_cache` advisory.
///
/// `restored` is false when the flush that follows the refresh failed (a
/// file edited while a gem compiled, a write error): the project's files
/// still pin the patches. What the refresh replaced is still said, with
/// one warning that those copies are the upstream builds under pins that
/// name the patched ones, and that the same command finishes the job once
/// the error is dealt with. The copies it left alone are not reported:
/// they hold the build the pins name, and their remedy (remove the files,
/// `bundle install`) is for a gem that is back on its upstream entry.
///
/// `half_applied` is the files a failed flush wrote and could not put back
/// ([`RestoreOutcome::half_applied`]): the warning then does not say that
/// nothing was written.
///
/// [`RestoreOutcome::half_applied`]: socket_patch_core::patch::redirect::upstream::RestoreOutcome::half_applied
fn report_refreshed_gems(
    common: &GlobalArgs,
    refresh: crate::commands::gem_refresh::RestoreRefresh,
    restored: bool,
    half_applied: &[String],
    out: &mut HostedLegOutcome,
) {
    use crate::commands::gem_refresh::Direction;
    use socket_patch_core::patch::redirect::upstream::GEM_STALE_CACHE;

    let mut report = refresh.report;
    // Whether or not the restore was then written: the archive is the
    // upstream gem now, and the advisory calls it a patched one to delete.
    out.warnings.retain(|(code, detail)| {
        code != GEM_STALE_CACHE
            || !refresh
                .replaced_archives
                .iter()
                .any(|path| detail.contains(&path.display().to_string()))
    });
    if restored {
        out.refreshed_installs = refresh.refreshed_installs;
    } else {
        // A dry run replaced nothing, and its preview is of a restore the
        // flush's checks refuse.
        if common.dry_run {
            return;
        }
        let refreshed = Direction::Upstream.refreshed_code();
        report.warnings.retain(|(code, _)| *code == refreshed);
        report.summary = None;
        if !report.warnings.is_empty() {
            report
                .warnings
                .push((GEM_REFRESHED_UNRESTORED, unrestored_detail(half_applied)));
        }
    }
    if common.json {
        out.warnings.extend(
            report
                .warnings
                .into_iter()
                .map(|(code, detail)| (code.to_string(), detail)),
        );
        return;
    }
    if !common.silent {
        for line in &report.progress {
            println!("{line}");
        }
    }
    out.warnings.extend(
        report
            .warnings
            .iter()
            .filter(|(code, _)| *code == GEM_STALE_CACHE)
            .map(|(code, detail)| (code.to_string(), detail.clone())),
    );
    if let Some(summary) = &report.summary {
        out.warnings.push((
            Direction::Upstream.stale_code().to_string(),
            summary.paragraph(),
        ));
    }
    if !restored {
        out.warnings.extend(
            report
                .warnings
                .into_iter()
                .filter(|(code, _)| *code == GEM_REFRESHED_UNRESTORED)
                .map(|(code, detail)| (code.to_string(), detail)),
        );
    }
}

/// Restore the in-scope hosted pins to their default upstream registry
/// entries (core `patch::redirect::upstream`): v5 hosted mode keeps no
/// ledger, so each pin's lock entry is re-resolved from the registry, and a
/// pin that cannot be is refused with the `git checkout` remedy. `api` is
/// the run's API client, built only when the gem leg needs a patch record
/// (see `refresh_restored_gems`).
pub(crate) async fn run_hosted_leg(
    common: &GlobalArgs,
    pins: &[HostedPin],
    api: &RunApiClient,
) -> HostedLegOutcome {
    run_hosted_leg_after(common, pins, api, &[]).await
}

/// [`run_hosted_leg`] for one project directory of a run over several:
/// `unwound_roots` are the directories whose own unwind of these pins the
/// run makes too and whose files do not show it (core
/// `RestoreOptions::unwound_roots`).
pub(crate) async fn run_hosted_leg_after(
    common: &GlobalArgs,
    pins: &[HostedPin],
    api: &RunApiClient,
    unwound_roots: &[std::path::PathBuf],
) -> HostedLegOutcome {
    use socket_patch_core::patch::redirect::upstream::{
        restore_upstream_with, PinStatus, RestoreOptions,
    };
    // The pins are the manifest's project's: restore them there.
    let rooted = common.at_project_root();
    let common: &GlobalArgs = &rooted;

    let mut out = HostedLegOutcome::default();
    if pins.is_empty() {
        return out;
    }
    // The vlt nodes the restored pins pin, read before the restore rewrites
    // them: the heal below invalidates the patched installed copies once the
    // registry pins are back.
    let vlt_lock = socket_patch_core::utils::fs::read_regular_to_string(
        &common
            .cwd
            .join(socket_patch_core::constants::npm_family::VLT_LOCK),
    )
    .await
    .ok();
    let origins = patch_server_origins(common);
    let purls: Vec<String> = pins.iter().map(|p| p.purl.clone()).collect();
    let vlt_targets = vlt_lock
        .as_deref()
        .map(|lock| {
            socket_patch_core::patch::redirect::vlt_heal::lock_targets(lock, &origins, &purls)
        })
        .unwrap_or_default();
    let opts = RestoreOptions {
        dry_run: common.dry_run,
        offline: common.offline,
        patch_server_origins: origins,
        // A binary bun.lockb pin refuses with the checkout remedy: its
        // rebuilt registry record is not byte-exact for every lock.
        bun_lockb: false,
        unwound_roots: unwound_roots.to_vec(),
    };
    let live_before = if common.dry_run {
        Default::default()
    } else {
        socket_patch_core::vendor::bun_lock::live_user_patch_keys(&common.cwd).await
    };
    // Bundler keeps a gem it already holds whatever source the lock
    // names: bring the project's installed copies and cached archives of
    // the restored gems back to the upstream gem. This runs before the
    // restored files are written (see `refresh_restored_gems`).
    let mut gem_refresh = None;
    let outcome = restore_upstream_with(&common.cwd, pins, &opts, async |resolved| {
        gem_refresh = refresh_restored_gems(common, resolved, api).await;
    })
    .await;
    for pin in &outcome.pins {
        match &pin.status {
            PinStatus::Restored => {
                if !common.json && !common.silent {
                    if common.dry_run {
                        println!("Would restore {} to its upstream registry entry", pin.purl);
                    } else {
                        println!("Restored {} to its upstream registry entry", pin.purl);
                    }
                }
                out.reverted.push(pin.purl.clone());
            }
            PinStatus::Refused(why) => {
                // Errors print even under --silent: this drives exit 1.
                if !common.json {
                    eprintln!("Error: {}", crate::ui::sentence_case(why));
                }
                out.failed.push((pin.purl.clone(), why.clone()));
            }
            // Not restored: the one write failure below covers them all.
            PinStatus::Unwritten => {}
        }
    }
    if let Some(e) = &outcome.flush_error {
        let why = if common.dry_run {
            format!("writing the restored lockfiles would fail: {e}")
        } else {
            format!("writing the restored lockfiles failed: {e}")
        };
        if !common.json {
            eprintln!("Error: {}", crate::ui::sentence_case(&why));
        }
        out.failed.push((WRITE_FAILURE_KEY.to_string(), why));
        // Only what the failed flush could not put back was edited.
        out.edited_files
            .extend(outcome.half_applied.iter().cloned());
    } else {
        out.edited_files
            .extend(outcome.reverted_files.iter().cloned());
    }
    out.warnings.extend(
        outcome
            .warnings
            .iter()
            .map(|(code, detail)| (code.to_string(), detail.clone())),
    );
    // Bun's hoisted linker keeps the patched copies of the pins it no
    // longer pins: say so, with the install that does reinstall.
    // A dry run says it too, so the preview's reinstall note names
    // `bun install --force` like the real run's.
    if outcome.flush_error.is_none() {
        use socket_patch_core::constants::npm_family::{BUN_LOCK, BUN_LOCKB};
        use socket_patch_core::vendor::bun_lock;
        let bun_purls = outcome
            .restored()
            .filter(|pin| pin.files.iter().any(|f| f == BUN_LOCK || f == BUN_LOCKB));
        let stale =
            bun_lock::stale_hoisted_copies(&common.cwd, bun_purls.map(|p| p.purl.as_str())).await;
        if !stale.is_empty() {
            out.warnings.push((
                "redirect_bun_reinstall_required".to_string(),
                bun_lock::reinstall_advisory(&stale),
            ));
        }
        // A `bun patch` keyed by a hosted URL the restore took out of the
        // lock stops applying.
        if !common.dry_run {
            let live_after = bun_lock::live_user_patch_keys(&common.cwd).await;
            for key in live_before.difference(&live_after) {
                out.warnings.push((
                    "redirect_bun_patched_dependency_dropped".to_string(),
                    bun_lock::dropped_patch_detail(key),
                ));
            }
        }
        // Another lock resolved from the restored Gemfile (a dual boot's
        // `Gemfile.next.lock`) is not written: name each one that still
        // holds a patch source this restore took out (#2715).
        {
            use socket_patch_core::crawlers::gem_other_locks::{details, Step, HOSTED_CODE};
            let gem_uuids: Vec<&str> = pins
                .iter()
                .filter(|pin| pin.purl.starts_with("pkg:gem/"))
                .filter(|pin| outcome.restored().any(|done| done.purl == pin.purl))
                .map(|pin| pin.uuid.as_str())
                .collect();
            for detail in details(&common.cwd, &gem_uuids, Step::Unwired).await {
                out.warnings.push((HOSTED_CODE.to_string(), detail));
            }
        }
        // pip, PDM, uv and Pipenv keep a same-version install through a
        // plain install or sync: name the reinstall that restores the
        // upstream bytes.
        use crate::commands::pypi_reinstall::{advisory, Tool, Unwound, HOSTED_CODE};
        let unwound: Vec<Unwound> = outcome
            .restored()
            .filter(|pin| pin.purl.starts_with("pkg:pypi/"))
            .filter_map(|pin| {
                let tool = Tool::of_files(&pin.files)?;
                Some(Unwound::new(&pin.purl, tool, &pin.files))
            })
            .collect();
        if let Some(detail) = advisory(&common.cwd, &unwound).await {
            out.warnings.push((HOSTED_CODE.to_string(), detail));
        }
    }
    // What the gem refresh replaced, and what is still the patched build.
    // After a failed flush: what it replaced under pins that are still
    // there.
    if let Some(refresh) = gem_refresh {
        report_refreshed_gems(
            common,
            refresh,
            outcome.flush_error.is_none(),
            &outcome.half_applied,
            &mut out,
        );
    }
    let unwound: Vec<_> = vlt_targets
        .into_iter()
        .filter(|t| out.reverted.iter().any(|p| p == &t.purl))
        .collect();
    out.warnings
        .extend(crate::commands::vlt_heal::rollback_heal(common, &unwound).await);
    // `rollback` and `remove` print these on stderr and store them in
    // `warnings[]`. A URL one of them quotes from the project (the key of
    // a `bun patch` holds the hosted tarball's URL, grant token and all)
    // is redacted here, once, for both.
    for (_, detail) in &mut out.warnings {
        *detail = socket_patch_core::utils::redact::redact_message(std::mem::take(detail));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::patch_server_origins_of;

    /// The warning of a restore that failed after the gem refresh says
    /// "not written" only when no file was: a flush that could not put a
    /// written file back names the files left restored instead.
    #[test]
    fn the_unrestored_warning_does_not_call_a_half_written_restore_unwritten() {
        let unwritten = super::unrestored_detail(&[]);
        assert!(unwritten.contains("were not written"), "{unwritten}");
        assert!(
            unwritten.contains("still pin the patched ones"),
            "{unwritten}"
        );
        let half = super::unrestored_detail(&["Gemfile".to_string()]);
        assert!(
            !half.contains("not written") && !half.contains("still pin"),
            "{half}"
        );
        assert!(
            half.contains("Gemfile left in the restored state"),
            "{half}"
        );
        for detail in [&unwritten, &half] {
            assert!(
                detail.contains("run the same command again to finish the restore"),
                "{detail}"
            );
        }
    }

    /// The list every reader recognizes hosted pins against: the patch
    /// server as given, the mirror as a mirror's base, and with a mirror
    /// the patch server first, because an upstream restore downloads from
    /// the first entry and must never ask the mirror.
    #[test]
    fn the_patch_server_comes_first_and_the_mirror_is_its_base() {
        let mirror = "https://repo.example/artifactory/socket-patch";
        let listed = format!("mirror+{mirror}");
        assert!(patch_server_origins_of(None, None).is_empty());
        assert!(patch_server_origins_of(Some("  "), Some("")).is_empty());
        assert_eq!(
            patch_server_origins_of(Some("http://127.0.0.1:4545"), None),
            ["http://127.0.0.1:4545"]
        );
        assert_eq!(
            patch_server_origins_of(None, Some(&format!("{mirror}/"))),
            ["https://patch.socket.dev", listed.as_str()]
        );
        assert_eq!(
            patch_server_origins_of(Some("http://127.0.0.1:4545"), Some(mirror)),
            ["http://127.0.0.1:4545", listed.as_str()]
        );
        // A base that does not parse is no mirror: it is not listed, and
        // its userinfo never becomes an accepted origin.
        assert!(
            patch_server_origins_of(None, Some("https://user:secret@repo.example/x")).is_empty()
        );
    }
}
