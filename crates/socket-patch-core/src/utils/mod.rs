pub mod cargo_build_cache;
pub mod cargo_home;
pub mod cargo_workspace;
pub mod composer_version;
pub mod concurrent;
pub mod containment;
pub(crate) mod digest;
pub(crate) mod durability;
pub mod env_compat;
pub mod failpoint;
pub mod fs;
pub(crate) mod go_env;
pub mod go_installed_tools;
pub mod group_commit;
pub mod hatch;
pub(crate) mod hatch_workspace;
pub(crate) mod http;
pub(crate) mod line_endings;
pub mod lock_fragments;
pub mod notice;
pub(crate) mod npm_range;
pub mod nuget_output_copies;
pub(crate) mod package_manager;
pub mod path_spelling;
pub mod pdm_lock;
pub(crate) mod pep440;
pub mod pipenv;
pub mod pnpm_workspace;
pub mod poetry_lock;
pub mod process;
pub mod purl;
pub mod purl_key;
pub mod python_lock;
pub mod python_script;
pub(crate) mod record_csv;
pub mod redact;
pub(crate) mod relpath;
pub mod repo_root;
pub(crate) mod requirements;
pub(crate) mod serde;
pub mod socket_cli_config;
pub mod socket_dir;
pub mod stdio;
pub mod target;
pub(crate) mod toml_edit_ext;
pub mod uri;
pub(crate) mod uv_workspace;
pub(crate) mod workspace_globs;
pub(crate) mod zip_entry;

/// Build test clients with the same explicit TLS provider as production.
/// With reqwest's `rustls-no-provider`, even a plain HTTP request made
/// with `Client::new` would require a process-wide provider.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn test_http_client() -> reqwest::Client {
    http::client_builder().build().expect("test HTTP client")
}
