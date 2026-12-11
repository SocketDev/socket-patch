//! The vendored close tells a gem library whose gemspec lists its files
//! with `git ls-files` to leave `.socket/` out of the gem it builds (#2354).

use crate::npm_fixture::dead_endpoint;
use crate::vendor_gem_lockfile_only_e2e::{run_vendor_human, write_fixture};

/// The gemspec `bundle gem` of Bundler 4.1 writes.
const BUNDLER_4_1: &str = r#"# frozen_string_literal: true

require_relative "lib/mylib/version"

Gem::Specification.new do |spec|
  spec.name = "mylib"
  spec.version = Mylib::VERSION
  spec.authors = ["A"]
  spec.summary = "s"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ Gemfile .gitignore])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]
end
"#;

/// Vendor the fixture gem beside `gemspec` (written as `mylib.gemspec`,
/// none when `None`) and return the human stdout of the run.
fn vendored_stdout(gemspec: Option<&str>) -> String {
    let tmp = tempfile::tempdir().unwrap();
    write_fixture(tmp.path(), "https://rubygems.org", &"0".repeat(64));
    if let Some(text) = gemspec {
        std::fs::write(tmp.path().join("mylib.gemspec"), text).unwrap();
    }
    let (code, stdout, stderr) = run_vendor_human(tmp.path(), "service", &dead_endpoint());
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("Vendored 1 package"), "{stdout}\n{stderr}");
    stdout
}

#[test]
fn a_gemspec_that_lists_committed_files_gets_a_next_step() {
    let stdout = vendored_stdout(Some(BUNDLER_4_1));
    let step = stdout
        .lines()
        .find(|line| line.contains("mylib.gemspec"))
        .unwrap_or_else(|| panic!("no next step names the gemspec:\n{stdout}"));
    assert!(step.trim_start().starts_with("3. "), "{stdout}");
    assert!(
        step.contains("`git ls-files`")
            && step.contains("`gem build`")
            && step.contains("Add `.socket/` to the paths the gemspec rejects"),
        "{stdout}"
    );
}

#[test]
fn a_gemspec_that_leaves_the_directory_out_gets_no_step() {
    let fixed = BUNDLER_4_1.replace(
        "bin/ Gemfile .gitignore",
        "bin/ Gemfile .gitignore .socket/",
    );
    let by_hand = BUNDLER_4_1
        .split("  gemspec = File")
        .next()
        .unwrap()
        .to_string()
        + "  spec.files = Dir[\"lib/**/*.rb\"]\nend\n";
    for gemspec in [Some(fixed.as_str()), Some(by_hand.as_str()), None] {
        let stdout = vendored_stdout(gemspec);
        assert!(
            !stdout.contains("gemspec") && !stdout.contains("  3. "),
            "{gemspec:?}\n{stdout}"
        );
    }
}
