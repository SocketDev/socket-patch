//! The vendored close tells a project whose Dockerfile installs gems from
//! the Gemfile pair alone to copy `.socket/vendor/` in that step (#2326).

use crate::npm_fixture::dead_endpoint;
use crate::vendor_gem_lockfile_only_e2e::{run_vendor_human, write_fixture};

/// The gem layer of the Dockerfile `rails new` generates.
const GEM_LAYER_FIRST: &str = "FROM ruby:3.3-slim AS build\n\
    WORKDIR /rails\n\
    ENV BUNDLE_DEPLOYMENT=\"1\" BUNDLE_PATH=\"/usr/local/bundle\"\n\
    COPY Gemfile Gemfile.lock ./\n\
    RUN bundle install && \\\n    rm -rf ~/.bundle/\n\
    COPY . .\n";

/// Vendor the fixture gem beside `dockerfile` (written as `name`, none when
/// `None`) and return the human stdout of the run.
fn vendored_stdout(dockerfile: Option<(&str, &str)>) -> String {
    let tmp = tempfile::tempdir().unwrap();
    write_fixture(tmp.path(), "https://rubygems.org", &"0".repeat(64));
    if let Some((name, text)) = dockerfile {
        std::fs::write(tmp.path().join(name), text).unwrap();
    }
    let (code, stdout, stderr) = run_vendor_human(tmp.path(), "service", &dead_endpoint());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("Vendored 1 package"), "{stdout}\n{stderr}");
    stdout
}

#[test]
fn a_gem_layer_without_the_vendor_dir_gets_a_next_step() {
    let stdout = vendored_stdout(Some(("Dockerfile", GEM_LAYER_FIRST)));
    let step = stdout
        .lines()
        .find(|line| line.contains("Dockerfile"))
        .unwrap_or_else(|| panic!("no next step names the Dockerfile:\n{stdout}"));
    assert!(step.trim_start().starts_with("3. "), "{stdout}");
    assert!(
        step.contains("`COPY .socket/vendor ./.socket/vendor`") && step.contains("bundle install"),
        "{stdout}"
    );
}

#[test]
fn a_containerfile_is_read_too() {
    let stdout = vendored_stdout(Some(("Containerfile", GEM_LAYER_FIRST)));
    assert!(
        stdout
            .lines()
            .any(|line| line.contains("Containerfile") && line.contains("COPY .socket/vendor")),
        "{stdout}"
    );
}

#[test]
fn a_layer_that_copies_the_vendor_dir_gets_no_step() {
    let fixed = GEM_LAYER_FIRST.replace(
        "COPY Gemfile Gemfile.lock ./\n",
        "COPY Gemfile Gemfile.lock ./\nCOPY .socket/vendor ./.socket/vendor\n",
    );
    for dockerfile in [
        Some(("Dockerfile", fixed.as_str())),
        Some((
            "Dockerfile",
            "FROM ruby:3.3\nCOPY . .\nRUN bundle install\n",
        )),
        None,
    ] {
        let stdout = vendored_stdout(dockerfile);
        assert!(
            !stdout.contains("COPY .socket/vendor") && !stdout.contains("  3. "),
            "{dockerfile:?}\n{stdout}"
        );
    }
}
