//! Hosted mode: rewrite ONLY the patched dependencies' lockfile /
//! registry-config entries to point at Socket's hosted patched artifacts.
//!
//! - [`engine`] — the one plan → rewrite → edits engine, over a
//!   [`ProjectView`](crate::vendor::lock_inventory::ProjectView), shared by
//!   the disk flow (`scan`/`get --mode hosted` in the CLI) and the
//!   in-memory engine.
//! - [`gem_fixes`] — one fix for every build of a gem the Bundler lock
//!   names as platform builds, each of which has a patch of its own.
//! - [`gem_index`] — what a gem patch registry lists, read before a lock
//!   of platform builds is pinned to it.
//! - [`governing_root`] — the workspace-member pre-check (a lock in an
//!   ancestor directory governs the project).
//! - [`guidance`] — the pnpm `trustLockfile` / npm `allow-remote`
//!   auto-config planners and their warning texts.
//! - [`vlt`] — the vlt install-state and `bun.lockb` presence checks.
//! - [`sbt_reads`] — the sbt resolution evidence a Maven candidate of an
//!   sbt build is gated on.
//! - [`memory`] — the engine over an in-memory repository (no filesystem,
//!   subprocesses, environment or telemetry), embedded by the Node addon
//!   (`socket-patch-node`) and the CLI's hidden `hosted-bundle` harness.

/// Limit each metadata field before copying it into a run or parsing it.
/// Larger values leave the target to the archive reader and its own limits.
const MAX_REFERENCE_FIELD_BYTES: usize = 4 * 1024 * 1024;

pub mod engine;
pub mod gem_fixes;
pub mod gem_index;
pub mod governing_root;
pub mod guidance;
pub mod memory;
pub mod npm_manifest;
pub mod render;
pub mod sbt_reads;
pub mod takeover;
pub mod vlt;
pub mod wheel_record;
