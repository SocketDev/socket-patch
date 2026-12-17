//! `vendor`: lockfile-only gems, pristine fetch order, no-network re-runs, bun, the hosted redirects, the failure paths, the `--silent` error output and the human render.
//!
//! One test binary per command: each module was its own binary.

#[path = "../common/rollback_json.rs"]
mod rollback_json;

#[path = "../vex_e2e_common/bun.rs"]
mod bun_vex;
#[path = "../common/mod.rs"]
mod common;
#[path = "../docker_common/mod.rs"]
mod docker_common;
#[path = "../docker_vendor_common/mod.rs"]
mod docker_vendor_common;

mod docker_vendor_common_selftest;
mod e2e_golang_redirect;
mod in_process_vendor_bun;
mod npm_fixture;
mod redirect_npm_allow_remote;
mod vendor_failure_paths;
mod vendor_gem_docker_layer;
mod vendor_gem_gemspec_files;
mod vendor_gem_lockfile_only_e2e;
mod vendor_nuget_inherited_sources;
mod vendor_nuget_lock_pin;
mod vendor_render;
mod vendor_rerun_no_network_e2e;
mod vendor_silent_errors;

// It loads `prebuilt_common` for itself.
#[allow(clippy::duplicate_mod)]
#[path = "../vendor_ecosystem_fixtures/mod.rs"]
mod fx;
#[path = "../prebuilt_common/mod.rs"]
mod prebuilt_common;
#[path = "../vlt_hosted_common/mod.rs"]
mod vlt_hosted_common;
#[path = "../vlt_hosted_common/vendored.rs"]
mod vlt_vendored;
