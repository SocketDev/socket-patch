//! The gemspec step a run names in its human "Next steps:" for a gem
//! library.
//!
//! The gemspec `bundle gem` writes lists the gem's files with
//! `git ls-files` and rejects a few prefixes (`bin/`, `Gemfile`,
//! `.gitignore`). A vendored run asks for a commit of `.socket/vendor/`,
//! and an agent run for one of `.socket/`, so the next `gem build` packs
//! that tree into the library's own gem: every vendored gem, the binaries
//! of its platform builds included (#2354). `gem build` says nothing about
//! it, and a pushed gem can be yanked but not replaced. The run cannot
//! edit the gemspec, but it can say so before the gem is built.
//!
//! The gemspec is Ruby and is read as text, never run. The reading is a
//! heuristic that only ever adds one line of advice, and stays silent when
//! it cannot tell: a gemspec that names the directory anywhere in its code
//! is taken to leave it out, and so is a file list that is narrowed (a
//! pathspec after `git ls-files`, a `select`, `filter`, `grep` or
//! `keep_if`) or that rejects every dotfile.

use std::path::Path;

/// The next step for a project in `root` whose gemspec packs the files
/// git tracks, `dir` among them once it is committed (`.socket`, the
/// directory of the manifest and of the vendored packages, relative to
/// `root`), or `None`.
pub(crate) fn packed_dir_step(root: &Path, dir: &str) -> Option<String> {
    let dir = dir.trim_end_matches('/');
    let mut gemspecs: Vec<String> = std::fs::read_dir(root)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        // What `gem build` and bundler's `gemspec` directive read.
        .filter(|name| !name.starts_with('.') && name.ends_with(".gemspec"))
        .collect();
    gemspecs.sort();
    gemspecs.into_iter().find_map(|name| {
        let text =
            socket_patch_core::utils::fs::read_regular_to_string_sync(&root.join(&name)).ok()?;
        packs_tracked_files(&text, dir).then(|| {
            format!(
                "{name} lists the gem's files with `git ls-files`, so `gem build` would pack \
                 the committed {dir}/ into the gem. Add `{dir}/` to the paths the gemspec \
                 rejects."
            )
        })
    })
}

/// Whether `gemspec` assigns its `files` from a `git ls-files` of the
/// whole repository, with nothing in sight that leaves `dir` out.
fn packs_tracked_files(gemspec: &str, dir: &str) -> bool {
    // Comment lines say nothing about what is packed (the template's own
    // comment names `git ls-files -z`).
    let code: Vec<&str> = gemspec
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    if code.iter().any(|line| line.contains(dir)) {
        return false;
    }
    code.iter().enumerate().any(|(at, line)| {
        lists_every_file(line) && assigns_files(&code[..=at]) && !narrowed(statement(&code[at..]))
    })
}

/// Whether `line` runs `git ls-files` with no pathspec: in backticks or
/// `%x`, or as the word list of an `IO.popen` (`%w[git ls-files -z]`,
/// `["git", "ls-files", "-z"]`).
fn lists_every_file(line: &str) -> bool {
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| c.is_whitespace() || c == ',')
            .map(|word| word.trim_matches(|c| c == '"' || c == '\'').to_string())
            .filter(|word| !word.is_empty())
            .collect()
    };
    line.match_indices("ls-files").any(|(at, found)| {
        let before = line[..at]
            .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | '"' | '\''));
        if !before.ends_with("git") {
            return false;
        }
        // The command ends where its quoting does.
        let after = &line[at + found.len()..];
        let end = after.find(['`', ']', ')', '}', '|']).unwrap_or(after.len());
        words(&after[..end])
            .iter()
            .all(|word| word.starts_with('-') && word != "--")
    })
}

/// The start of an attribute assignment (`spec.files =`, `s.files +=`,
/// `spec.files.concat(`): the attribute's name.
fn assigned_attr(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let (receiver, rest) = line.split_once('.')?;
    let word = |text: &str| {
        !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if !word(receiver) {
        return None;
    }
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (attr, tail) = rest.split_at(end);
    let tail = tail.trim_start();
    let assigns = (tail.starts_with('=') && !tail.starts_with("=="))
        || tail.starts_with("+=")
        || tail.starts_with("<<")
        || tail.starts_with(".concat");
    (word(attr) && assigns).then_some(attr)
}

/// Whether the statement the last of `lines` belongs to assigns `files`:
/// the nearest attribute assignment at or above it.
fn assigns_files(lines: &[&str]) -> bool {
    lines.iter().rev().find_map(|line| assigned_attr(line)) == Some("files")
}

/// The lines of the statement that starts on the first of `lines`: up to
/// the next attribute assignment.
fn statement<'a>(lines: &'a [&'a str]) -> &'a [&'a str] {
    let end = lines
        .iter()
        .skip(1)
        .position(|line| assigned_attr(line).is_some())
        .map_or(lines.len(), |next| next + 1);
    &lines[..end]
}

/// Whether the statement keeps only some of the listed files, in a way
/// this reading cannot follow, or rejects every dotfile.
fn narrowed(statement: &[&str]) -> bool {
    const KEEPS_SOME: &[&str] = &[".select", ".filter", ".grep(", ".grep ", ".keep_if"];
    const NO_DOTFILES: &[&str] = &[
        "start_with?(\".\")",
        "start_with?('.')",
        "\\A\\.}",
        "^\\.}",
        "\\A\\.)",
        "^\\.)",
    ];
    statement.iter().any(|line| {
        KEEPS_SOME
            .iter()
            .chain(NO_DOTFILES)
            .any(|mark| line.contains(mark))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file list of the gemspec `bundle gem` writes on Bundler 4.1.
    const BUNDLER_4_1: &str = r#"Gem::Specification.new do |spec|
  spec.name = "mylib"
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
end
"#;

    /// The same of Bundler 2.6.
    const BUNDLER_2_6: &str = r#"Gem::Specification.new do |spec|
  spec.name = "mylib"
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ test/ spec/ features/ .git appveyor Gemfile])
    end
  end
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
end
"#;

    /// Older templates, which many libraries still carry.
    const BUNDLER_2_3: &str = r#"Gem::Specification.new do |spec|
  spec.files = Dir.chdir(__dir__) do
    `git ls-files -z`.split("\x0").reject do |f|
      (f == __FILE__) || f.match(%r{\A(?:(?:bin|test|spec|features)/|\.(?:git|travis|circleci)|appveyor)})
    end
  end
  spec.bindir = "exe"
end
"#;
    const BUNDLER_1: &str = "Gem::Specification.new do |s|\n  s.files         = `git ls-files -z`.split(\"\\x0\").reject { |f| f.match(%r{^(test|spec|features)/}) }\n  s.executables   = s.files.grep(%r{^exe/}) { |f| File.basename(f) }\nend\n";

    fn packs(gemspec: &str) -> bool {
        packs_tracked_files(gemspec, ".socket")
    }

    #[test]
    fn every_bundle_gem_template_packs_the_directory() {
        for gemspec in [BUNDLER_4_1, BUNDLER_2_6, BUNDLER_2_3, BUNDLER_1] {
            assert!(packs(gemspec), "{gemspec}");
        }
    }

    #[test]
    fn every_spelling_of_the_listing_is_seen() {
        for listing in [
            "`git ls-files`.split($/)",
            "`git ls-files -z`.split(\"\\x0\")",
            "%x(git ls-files -z).split(\"\\x0\")",
            "%x{git ls-files}.split(\"\\n\")",
            "IO.popen(%w[git ls-files -z], chdir: __dir__, &:read).split(\"\\x0\")",
            "IO.popen([\"git\", \"ls-files\", \"-z\"]).read.split(\"\\x0\")",
            "`git ls-files -z --recurse-submodules`.split(\"\\x0\")",
        ] {
            for attr in ["spec.files =", "s.files   =", "spec.files +="] {
                let gemspec =
                    format!("Gem::Specification.new do |spec|\n  {attr} {listing}\nend\n");
                assert!(packs(&gemspec), "{gemspec}");
            }
        }
    }

    #[test]
    fn a_gemspec_that_names_the_directory_is_left_alone() {
        let fixed = BUNDLER_4_1.replace(".gitignore]", ".gitignore .socket/]");
        assert!(!packs(&fixed));
        // A manifest kept elsewhere is judged by its own directory.
        assert!(packs_tracked_files(&fixed, "ops/patches"));
        assert!(!packs_tracked_files(
            &fixed.replace(".socket/", "ops/patches/"),
            "ops/patches"
        ));
        // A comment that names it rejects nothing.
        let commented = BUNDLER_4_1.replace("  gemspec =", "  # .socket/ is packed\n  gemspec =");
        assert!(packs(&commented));
    }

    #[test]
    fn a_narrowed_listing_is_left_alone() {
        for files in [
            // A pathspec.
            "`git ls-files -z -- lib exe`.split(\"\\x0\")",
            "`git ls-files lib`.split($/)",
            "IO.popen(%w[git ls-files -z -- lib/*], &:read).split(\"\\x0\")",
            // A filter that keeps some of the files.
            "`git ls-files -z`.split(\"\\x0\").select { |f| f.start_with?(\"lib/\") }",
            "`git ls-files -z`.split(\"\\x0\").grep(%r{\\Alib/})",
            "`git ls-files -z`.split(\"\\x0\").filter { |f| f.end_with?(\".rb\") }",
            // Every dotfile rejected.
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f.start_with?(\".\") }",
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f.match?(%r{\\A\\.}) }",
            // No listing of git's files at all.
            "Dir[\"lib/**/*.rb\"]",
            "Dir.glob(\"{lib,exe}/**/*\")",
        ] {
            let gemspec = format!(
                "Gem::Specification.new do |spec|\n  spec.files = {files}\n  spec.bindir = \"exe\"\nend\n"
            );
            assert!(!packs(&gemspec), "{gemspec}");
        }
        // The filter may sit on a later line of the statement.
        let later = "Gem::Specification.new do |spec|\n  spec.files = `git ls-files -z`.split(\"\\x0\")\n    .select { |f| f.start_with?(\"lib/\") }\n  spec.bindir = \"exe\"\nend\n";
        assert!(!packs(later));
    }

    #[test]
    fn only_the_files_attribute_is_judged() {
        // Another attribute's listing packs nothing.
        let test_files = "Gem::Specification.new do |s|\n  s.files = Dir[\"lib/**/*\"]\n  s.test_files = `git ls-files`.split($/)\nend\n";
        assert!(!packs(test_files));
        // A listing kept in a local variable is not followed.
        let local = "files = `git ls-files`.split($/)\nGem::Specification.new do |s|\n  s.name = \"x\"\nend\n";
        assert!(!packs(local));
        // Not git's listing.
        let other = "Gem::Specification.new do |s|\n  s.files = `hg ls-files`.split($/)\nend\n";
        assert!(!packs(other));
    }

    #[test]
    fn the_step_names_the_gemspec_and_the_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert_eq!(packed_dir_step(root, ".socket"), None);
        std::fs::write(root.join("mylib.gemspec"), BUNDLER_4_1).unwrap();
        // Not a gemspec `gem build` or bundler reads.
        std::fs::write(root.join(".hidden.gemspec"), BUNDLER_4_1).unwrap();
        std::fs::write(
            root.join("a.gemspec"),
            "Gem::Specification.new { |s| s.files = [] }\n",
        )
        .unwrap();
        assert_eq!(
            packed_dir_step(root, ".socket/").as_deref(),
            Some(
                "mylib.gemspec lists the gem's files with `git ls-files`, so `gem build` would \
                 pack the committed .socket/ into the gem. Add `.socket/` to the paths the \
                 gemspec rejects."
            )
        );
        // No sentence runs past 25 words.
        let step = packed_dir_step(root, ".socket").unwrap();
        for sentence in step.split(". ") {
            assert!(sentence.split_whitespace().count() <= 25, "{sentence}");
        }
    }
}
