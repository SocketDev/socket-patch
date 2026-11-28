//! The line a run prints for a gem a Bundler lock names as precompiled
//! platform builds: which of them are patched. Hosted mode says it of the
//! locked builds of a pin, vendored mode of the trees of a vendored copy.

use socket_patch_core::hosted::engine::PinReport;
use socket_patch_core::utils::purl::purl_parts;

/// Which builds are patched of each gem the Bundler lock names as
/// precompiled platform builds, one line per gem. Such a gem takes its
/// patch registry as the one source of every locked build, and the
/// registry serves a patched build for some platforms and upstream's own
/// gem for the rest, so the summary's "1 package" does not say which
/// machines run patched code. Not a warning: nothing here needs doing.
///
/// - `nokogiri 1.19.3: patched for arm64-darwin, x86_64-linux-gnu`
/// - a platform with no patched build yet: `…: patched for
///   x86_64-linux-gnu; upstream gem kept for arm64-darwin (no patched
///   build yet)`
/// - a patched build that this run found for a platform of a lock already
///   on the registry: `…: now also patched for arm64-darwin; already
///   patched for x86_64-linux-gnu`
/// - a build this run put back on upstream's gem, because the patched
///   build its lock entry pinned was withdrawn: `…: patched for
///   arm64-darwin; upstream gem back for x86_64-linux-gnu (its patched
///   build was withdrawn)`, before the builds that never had one
/// - a gem left where it is under one of the quiet skips
///   (`engine::is_quiet_gem_skip`), in the skip's own sentence: `…: no
///   patched build yet for arm64-darwin, x86_64-linux-gnu; left on its
///   upstream registry`
///
/// The ruby-platform gem, where the lock names it beside the platform
/// builds, is the platform `ruby`. A dry run says `would be patched for`
/// (`would also be patched for`) of the builds a wet run would put in
/// place, and `upstream gem would be back for` of those it would put back.
/// `reports` are the run's pins per locked build (`engine::pin_reports`),
/// `skipped` its skips. Vendored mode says the same of a gem it vendors
/// as platform gems, with a tree in place of a locked build
/// ([`format_vendored_gem_build_lines`]).
pub(crate) fn format_gem_build_lines(
    reports: &[socket_patch_core::hosted::engine::PinReport],
    skipped: &[socket_patch_core::hosted::engine::SkippedPatch],
    dry_run: bool,
) -> Vec<String> {
    use socket_patch_core::hosted::engine::{is_quiet_gem_skip, PinReport};
    // Per gem patch, in report order: its locked builds.
    let mut gems: Vec<(&str, Vec<&PinReport>)> = Vec::new();
    for report in reports {
        let Some(gem_fix) = report.gem_fix.as_deref() else {
            continue;
        };
        match gems.iter_mut().find(|(fix, _)| *fix == gem_fix) {
            Some((_, builds)) => builds.push(report),
            None => gems.push((gem_fix, vec![report])),
        }
    }
    let mut lines: Vec<String> = Vec::new();
    for (_, builds) in gems {
        let Some((_, name, version)) = builds.first().and_then(|build| purl_parts(&build.purl))
        else {
            continue;
        };
        let platforms = |keep: &dyn Fn(&PinReport) -> bool| -> String {
            let named: Vec<&str> = builds
                .iter()
                .filter(|build| keep(build))
                .map(|build| build.platform.as_deref().unwrap_or("ruby"))
                .collect();
            named.join(", ")
        };
        let now = platforms(&|build| build.uuid.is_some() && build.newly_patched);
        let before = platforms(&|build| build.uuid.is_some() && !build.newly_patched);
        let is_back = |build: &PinReport| build.uuid.is_none() && build.withdrawn;
        let back = platforms(&is_back);
        let kept = platforms(&|build| build.uuid.is_none() && !build.withdrawn);
        let (first, also) = if dry_run {
            ("would be patched for", "would also be patched for")
        } else {
            ("patched for", "now also patched for")
        };
        let mut parts: Vec<String> = Vec::new();
        match (now.is_empty(), before.is_empty()) {
            (false, true) => parts.push(format!("{first} {now}")),
            (false, false) => {
                parts.push(format!("{also} {now}"));
                parts.push(format!("already patched for {before}"));
            }
            (true, false) => parts.push(format!("patched for {before}")),
            // No locked build is patched: the lock followed a withdrawn
            // build back to upstream's gem.
            (true, true) => {}
        }
        if !back.is_empty() {
            let is = if dry_run { "would be back" } else { "back" };
            let why = match builds.iter().filter(|build| is_back(build)).count() {
                1 => "its patched build was withdrawn",
                _ => "their patched builds were withdrawn",
            };
            parts.push(format!("upstream gem {is} for {back} ({why})"));
        }
        if !kept.is_empty() {
            parts.push(format!(
                "upstream gem kept for {kept} (no patched build yet)"
            ));
        }
        lines.push(format!("{name} {version}: {}", parts.join("; ")));
    }
    lines.extend(
        skipped
            .iter()
            .filter(|skip| is_quiet_gem_skip(&skip.reason))
            .filter_map(|skip| skip.detail.clone()),
    );
    lines
}

/// Which trees are patched of each gem vendored as platform gems that
/// holds upstream's own gem for a locked platform, or that this run
/// brought in step with the builds the patch registry lists: hosted
/// mode's line for such a gem, one per gem ([`format_gem_build_lines`]).
/// A gem whose every tree is a patched build says nothing here, as before.
/// `reports` are the run's reports per tree
/// (`crate::commands::vendor::gem_build_reports`).
pub(crate) fn format_vendored_gem_build_lines(reports: &[PinReport], dry_run: bool) -> Vec<String> {
    let mut fixes: Vec<&str> = Vec::new();
    for report in reports {
        if let Some(fix) = report.gem_fix.as_deref().filter(|fix| !fixes.contains(fix)) {
            fixes.push(fix);
        }
    }
    let mut said: Vec<PinReport> = Vec::new();
    for fix in fixes {
        let of_gem = |report: &&PinReport| report.gem_fix.as_deref() == Some(fix);
        let builds: Vec<&PinReport> = reports.iter().filter(of_gem).collect();
        let patched = |build: &&&PinReport| build.uuid.is_some();
        let gained = builds
            .iter()
            .filter(patched)
            .any(|build| build.newly_patched)
            && builds
                .iter()
                .filter(patched)
                .any(|build| !build.newly_patched);
        if gained || builds.iter().any(|build| build.uuid.is_none()) {
            said.extend(builds.into_iter().cloned());
        }
    }
    format_gem_build_lines(&said, &[], dry_run)
}
