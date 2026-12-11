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
//! it cannot tell. Only the statements that assign or change the `files`
//! attribute are judged, each as far as its indentation reaches. A gemspec
//! that names the directory as a path anywhere in its code is taken to
//! leave it out, and so is a file list that is narrowed (a pathspec after
//! `git ls-files`, a shell pipe, a `select`, `filter`, `grep`, `keep_if`
//! or `&`) or that rejects every dotfile.

use std::path::Path;

/// The next step for a project in `root` whose gemspec packs the files
/// git tracks, `dir` among them once it is committed (`.socket`, the
/// directory of the manifest and of the vendored packages, relative to
/// `root`), or `None`.
pub(crate) fn packed_dir_step(root: &Path, dir: &str) -> Option<String> {
    let dir = dir.trim_end_matches('/');
    if dir.is_empty() {
        return None;
    }
    let mut gemspecs: Vec<String> = std::fs::read_dir(root)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        // What bundler's `gemspec` directive finds (`{,*}.gemspec`).
        .filter(|name| name == ".gemspec" || (!name.starts_with('.') && name.ends_with(".gemspec")))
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

/// Whether `gemspec` leaves its `files` as a `git ls-files` of the whole
/// repository, with nothing in sight that leaves `dir` out.
fn packs_tracked_files(gemspec: &str, dir: &str) -> bool {
    // Comments say nothing about what is packed (the template's own
    // comment names `git ls-files -z`).
    let code: Vec<&str> = gemspec
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(|line| line.split(" # ").next().unwrap_or(line))
        .collect();
    if code.iter().any(|line| names_path(line, dir)) {
        return false;
    }
    // The statements on `files`, in file order: each one sets the list,
    // adds to it, or changes it.
    let mut packs = false;
    for (kind, statement) in files_statements(&code) {
        // A new list that is not made from the old one starts over.
        let from_old = statement[0]
            .split_once('=')
            .is_some_and(|(_, value)| value.contains(".files"))
            || statement[1..].iter().any(|line| line.contains(".files"));
        if kind == Kind::Assign && !from_old {
            packs = false;
        }
        let narrowed = narrowed(statement);
        if statement.iter().any(|line| lists_every_file(line)) {
            if !narrowed {
                packs = true;
            }
        } else if narrowed && kind != Kind::Append {
            // `spec.files = spec.files.select { … }`, `spec.files.select!`.
            packs = false;
        }
    }
    packs
}

/// Whether `line` names the path `dir`: the text, with no word character
/// on either side (`.socket/`, not the host `docs.socket.dev`).
fn names_path(line: &str, dir: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(dir).any(|(at, found)| {
        !line[..at].chars().next_back().is_some_and(word)
            && !line[at + found.len()..]
                .chars()
                .next()
                .is_some_and(|c| word(c) || c == '-' || c == '.')
    })
}

/// What a statement does to the `files` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `spec.files = …`
    Assign,
    /// `spec.files += …`, `<<`, `|=`, `.concat(…)`, `.push(…)`
    Append,
    /// `spec.files -= …`, `spec.files.reject! { … }` and any other call.
    Change,
}

/// What the statement that starts on `line` does to `files`, when the
/// line starts one (`spec.files`, `s.files`, any receiver).
fn files_head(line: &str) -> Option<Kind> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let (receiver, rest) = line.trim_start().split_once('.')?;
    if receiver.is_empty() || !receiver.chars().all(word) {
        return None;
    }
    let tail = rest.strip_prefix("files")?;
    if tail.chars().next().is_some_and(word) {
        return None;
    }
    let tail = tail.trim_start();
    if ["+=", "<<", "|=", ".concat", ".push"]
        .iter()
        .any(|op| tail.starts_with(op))
    {
        Some(Kind::Append)
    } else if tail.starts_with("-=") || tail.starts_with('.') || tail.starts_with("&.") {
        Some(Kind::Change)
    } else if tail.starts_with('=') && !tail.starts_with("==") && !tail.starts_with("=~") {
        Some(Kind::Assign)
    } else {
        None
    }
}

/// The statements of `code` that start with the `files` attribute, each
/// with the lines its indentation holds: the deeper ones, and a closer or
/// a chained call at its own depth (`end`, `}`, `.reject { … }`).
fn files_statements<'a>(code: &'a [&'a str]) -> Vec<(Kind, &'a [&'a str])> {
    let indent = |line: &str| line.len() - line.trim_start().len();
    let mut out = Vec::new();
    let mut at = 0;
    while at < code.len() {
        let Some(kind) = files_head(code[at]) else {
            at += 1;
            continue;
        };
        let depth = indent(code[at]);
        let mut end = at + 1;
        while end < code.len() {
            let line = code[end];
            let text = line.trim_start();
            let continues = text.is_empty()
                || indent(line) > depth
                || (indent(line) == depth
                    && (["}", ")", "]", ".", "&."]
                        .iter()
                        .any(|mark| text.starts_with(mark))
                        || text == "end"
                        || text.starts_with("end.")
                        || text.starts_with("end ")));
            if !continues {
                break;
            }
            end += 1;
        }
        out.push((kind, &code[at..end]));
        at = end;
    }
    out
}

/// Whether `line` runs `git ls-files` with no pathspec and no shell
/// filter: in backticks or `%x`, or as the word list of an `IO.popen`
/// (`%w[git ls-files -z]`, `["git", "ls-files", "-z"]`).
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
        // The command ends where its quoting does. What a shell pipe
        // keeps of the listing is not read.
        // A command in a string (`IO.popen("git ls-files -z", chdir: …)`)
        // ends at its closing quote.
        let after = &line[at + found.len()..];
        let quote = line[..at]
            .trim_end()
            .strip_suffix("git")
            .filter(|_| before.len() + 1 >= at)
            .and_then(|opened| opened.chars().next_back())
            .filter(|c| matches!(c, '"' | '\''));
        let end = match quote {
            Some(quote) => after.find(quote),
            None => after.find(['`', ']', ')', '}']),
        }
        .unwrap_or(after.len());
        let command = &after[..end];
        !command.contains('|')
            && words(command)
                .iter()
                .all(|word| word.starts_with('-') && word != "--")
    })
}

/// Whether the statement keeps only some of the listed files, in a way
/// this reading cannot follow, or rejects every dotfile.
fn narrowed(statement: &[&str]) -> bool {
    const KEEPS_SOME: &[&str] = &[".select", ".filter", ".grep(", ".grep ", ".keep_if", " & "];
    statement
        .iter()
        .any(|line| KEEPS_SOME.iter().any(|mark| line.contains(mark)) || rejects_dotfiles(line))
}

/// Whether `line` tests a path for a leading dot: `f.start_with?(".")`
/// on the path itself (not on `File.basename(f)`), or a pattern anchored
/// at the start (`\A\.`, `^\.`) that goes on to no particular name.
fn rejects_dotfiles(line: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let call = ".start_with?(";
    let by_prefix = line.match_indices(call).any(|(at, found)| {
        let args = &line[at + found.len()..];
        let args = &args[..args.find(')').unwrap_or(args.len())];
        line[..at].chars().next_back().is_some_and(word)
            && args
                .split(',')
                .any(|arg| matches!(arg.trim(), "\".\"" | "'.'"))
    });
    let by_pattern = ["\\A\\.", "^\\."].iter().any(|anchor| {
        line.match_indices(anchor).any(|(at, found)| {
            !line[at + found.len()..]
                .chars()
                .next()
                .is_some_and(|c| word(c) || matches!(c, '(' | '[' | '{'))
        })
    });
    by_prefix || by_pattern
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
            "IO.popen(\"git ls-files -z\", chdir: __dir__, &:read).split(\"\\x0\")",
            "IO.popen('git ls-files', chdir: __dir__, err: IO::NULL, &:readlines)",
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
            "IO.popen(\"git ls-files -z -- lib\", chdir: __dir__, &:read).split(\"\\x0\")",
            // A filter that keeps some of the files.
            "`git ls-files -z`.split(\"\\x0\").select { |f| f.start_with?(\"lib/\") }",
            "`git ls-files -z`.split(\"\\x0\").grep(%r{\\Alib/})",
            "`git ls-files -z`.split(\"\\x0\").filter { |f| f.end_with?(\".rb\") }",
            // Every dotfile rejected.
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f.start_with?(\".\") }",
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f.match?(%r{\\A\\.}) }",
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f.match?(/^\\./) }",
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f =~ /\\A\\./ }",
            "`git ls-files -z`.split(\"\\x0\").reject { |f| f.start_with?(\"test/\", \".\") }",
            // A filter in the shell, or a list the listing only cuts down.
            "`git ls-files -z | grep -z '^lib/'`.split(\"\\x0\")",
            "Dir[\"lib/**/*\"] & `git ls-files -z`.split(\"\\x0\")",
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
    fn a_dot_test_on_a_file_name_or_one_directory_rejects_too_little() {
        for reject in [
            "File.basename(f).start_with?(\".\")",
            "f.start_with?(\".git\")",
            "f.match?(%r{\\A\\.(?:git|circleci)})",
            "f.match?(/^\\.github/)",
        ] {
            let gemspec = format!(
                "Gem::Specification.new do |spec|\n  spec.files = `git ls-files -z`.split(\"\\x0\").reject {{ |f| {reject} }}\nend\n"
            );
            assert!(packs(&gemspec), "{gemspec}");
        }
    }

    #[test]
    fn a_later_statement_on_files_is_followed() {
        let listed =
            "Gem::Specification.new do |spec|\n  spec.files = `git ls-files -z`.split(\"\\x0\")\n";
        for (later, packed) in [
            // Narrowed afterwards.
            (
                "  spec.files = spec.files.select { |f| f.start_with?(\"lib/\") }\n",
                false,
            ),
            (
                "  spec.files.select! { |f| f.start_with?(\"lib/\") }\n",
                false,
            ),
            ("  spec.files.reject! { |f| f.start_with?(\".\") }\n", false),
            ("  spec.files -= Dir[\".socket/**/*\"]\n", false),
            // Replaced by a list that is written out.
            ("  spec.files = Dir[\"lib/**/*.rb\"]\n", false),
            // Still every tracked file.
            (
                "  spec.files += Dir[\"ext/**/*\"].select { |f| File.file?(f) }\n",
                true,
            ),
            (
                "  spec.files.reject! { |f| f.start_with?(\"test/\") }\n",
                true,
            ),
            ("  spec.files = spec.files.sort\n", true),
            (
                "  spec.executables = spec.files.grep(%r{\\Aexe/}) { |f| File.basename(f) }\n",
                true,
            ),
        ] {
            let gemspec = format!("{listed}{later}end\n");
            assert_eq!(packs(&gemspec), packed, "{gemspec}");
        }
        // Added to a list that is written out.
        let added = "Gem::Specification.new do |s|\n  s.files = Dir[\"lib/**/*\"]\n  s.files += `git ls-files`.split($/)\nend\n";
        assert!(packs(added));
    }

    #[test]
    fn only_a_path_names_the_directory() {
        // A host name and a longer name are not the directory.
        for other in [
            "  spec.homepage = \"https://docs.socket.dev\"\n",
            "  spec.metadata[\"x\"] = \"lib/.socketrc\"\n",
        ] {
            let gemspec = BUNDLER_4_1.replace("  spec.bindir", &format!("{other}  spec.bindir"));
            assert!(packs(&gemspec), "{gemspec}");
        }
        // A comment at the end of a line rejects nothing.
        let trailing =
            BUNDLER_4_1.replace("(f == gemspec) ||", "(f == gemspec) || # not .socket/ yet");
        assert!(packs(&trailing));
    }

    #[test]
    fn only_the_files_attribute_is_judged() {
        // A listing in a statement of its own, after a list written out.
        for other in [
            "  tracked = `git ls-files -z`.split(\"\\x0\")\n  s.test_files = tracked.grep(/test/)\n",
            "  s.metadata[\"tracked\"] = `git ls-files`.strip\n",
            "  s.add_dependency \"rack\"\n  puts `git ls-files`\n",
        ] {
            let gemspec = format!(
                "Gem::Specification.new do |s|\n  s.files = Dir[\"lib/**/*\"]\n{other}end\n"
            );
            assert!(!packs(&gemspec), "{gemspec}");
        }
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
        // The one dotfile bundler's `gemspec` directive reads.
        std::fs::write(root.join(".gemspec"), BUNDLER_1).unwrap();
        assert!(
            packed_dir_step(root, ".socket").is_some_and(|step| step.starts_with(".gemspec lists"))
        );
        std::fs::remove_file(root.join(".gemspec")).unwrap();
        std::fs::write(root.join("mylib.gemspec"), BUNDLER_4_1).unwrap();
        // A manifest in the project root has no directory to name.
        assert_eq!(packed_dir_step(root, ""), None);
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
