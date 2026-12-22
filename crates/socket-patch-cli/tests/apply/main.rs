//! `apply`: invariants, network behavior, silent/exit modes, the `--json`
//! failure paths and their human render checks, and the gem and npm
//! multi-copy apply paths.
//!
//! One test binary per command: each module was its own binary.

#[path = "../common/cargo_lock_source.rs"]
mod cargo_lock_source_fixture;
#[path = "../common/mod.rs"]
mod common;
#[path = "../common/rollback_json.rs"]
mod rollback_json;
#[path = "../vlt_hosted_common/mod.rs"]
mod vlt_hosted_common;
#[path = "../vlt_hosted_common/vendored.rs"]
mod vlt_vendored;

mod apply_atomicity;
mod apply_failure_paths;
mod apply_fixture;
mod apply_invariants;
mod apply_network;
mod apply_render;
mod apply_silent_staging_errors;
mod bun_global_store;
mod cargo_lock_source;
mod check_verifies_installed_tree;
mod cli_gem_variant_mismatch_policy;
mod e2e_safety_advisories;
mod gem_bootsnap_stale_cache;
mod gem_other_platform_record;
mod gem_patch_update_qualified;
mod gem_ruby_copy_platform_records;
mod gem_stale_bundler_plugin;
mod gem_unmatched_copy_reporting;
mod gem_without_lib_dir;
mod hosted_superseded_record;
mod in_process_gem_config_warning;
mod in_process_gem_fallback_home;
mod in_process_gem_multicopy;
mod in_process_npm_multicopy;
mod in_process_variant_apply_failure;
mod legacy_blob_dir;
mod linked_package_containment;
mod lockfile_only_skip;
mod nuget_output_and_signing;
mod pnpm_global_virtual_store;
mod pypi_release_variants;
mod stale_patch_skip;
mod superseded_record_without_sources;
mod vendor_owned_needs_no_sources;
