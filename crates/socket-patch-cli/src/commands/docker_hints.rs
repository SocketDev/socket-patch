//! The Docker step a vendored gem run names in its human "Next steps:".
//!
//! A vendored gem is a `path:` gem under `.socket/vendor/gem/`, so
//! `bundle install` needs that directory wherever it runs. The usual
//! Dockerfile gem layer copies `Gemfile` and `Gemfile.lock` on their own
//! and installs before the rest of the project is copied (the Dockerfile
//! `rails new` writes does); after vendoring that step stops with "The path
//! `…/.socket/vendor/gem/<uuid>/<gem>` does not exist". The run cannot fix
//! the Dockerfile, but it can say so before the image build fails.
//!
//! The reading is a heuristic over the instructions of one file, with no
//! build arguments expanded and no `.dockerignore` read. It only ever adds
//! one line of advice, and stays silent when it cannot tell.

use std::path::Path;

/// The file names read, in the project root: Docker's default and
/// Podman's.
const DOCKERFILES: &[&str] = &["Dockerfile", "Containerfile"];

/// The `COPY` line that brings the vendored gems into the image.
const VENDOR_DIR: &str = ".socket/vendor";

/// The next step for a project in `cwd` whose Dockerfile runs
/// `bundle install` in a stage that copied the Gemfile pair and nothing
/// that holds `.socket/vendor/`, or `None`.
pub(crate) fn gem_layer_step(cwd: &Path) -> Option<String> {
    DOCKERFILES.iter().find_map(|name| {
        let text =
            socket_patch_core::utils::fs::read_regular_to_string_sync(&cwd.join(name)).ok()?;
        let copy = missing_vendor_copy(&text)?;
        Some(format!(
            "{name} runs `bundle install` with only the Gemfile and its lock in the image, and \
             the vendored gems are `path:` gems under {VENDOR_DIR}/: add `{copy}` before that \
             step, or the image build fails there with \"The path … does not exist\"."
        ))
    })
}

/// The `COPY` instruction a Dockerfile lacks, when one of its stages runs
/// `bundle install` after copying the Gemfile pair and before copying
/// anything that holds `.socket/vendor/`.
fn missing_vendor_copy(dockerfile: &str) -> Option<String> {
    // Per stage: where the Gemfile pair was copied to, while nothing that
    // holds the vendored gems has been.
    let mut pair_dest: Option<String> = None;
    let mut vendor_copied = false;
    for instruction in instructions(dockerfile) {
        let (keyword, args) = match instruction.split_once(char::is_whitespace) {
            Some((keyword, args)) => (keyword, args.trim()),
            None => (instruction.as_str(), ""),
        };
        match keyword.to_ascii_uppercase().as_str() {
            "FROM" => {
                pair_dest = None;
                vendor_copied = false;
            }
            "COPY" | "ADD" => {
                let Some((sources, dest)) = copy_operands(args) else {
                    continue;
                };
                if sources.iter().any(|source| holds_vendor_dir(source)) {
                    vendor_copied = true;
                } else if sources.iter().any(|source| is_gemfile_pair(source)) {
                    pair_dest = Some(dest);
                }
            }
            "RUN" => {
                // A bind mount can bring the whole build context in for
                // this one step: what it holds is not read here.
                if args.contains("type=bind") {
                    continue;
                }
                if runs_bundle_install(args) && !vendor_copied {
                    if let Some(dest) = &pair_dest {
                        return Some(vendor_copy_line(dest));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// The instructions of a Dockerfile: comment and blank lines dropped, a
/// line ending in the default escape (`\`) joined to the next.
fn instructions(dockerfile: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in dockerfile.lines() {
        let line = line.trim();
        // A comment line inside a continued instruction is dropped too.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.strip_suffix('\\') {
            Some(head) => {
                current.push_str(head);
                current.push(' ');
            }
            None => {
                current.push_str(line);
                out.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// The sources and the destination of a `COPY` or `ADD` from the build
/// context, in the shell form or the JSON form. `None` for a copy from
/// another stage or image (`--from=`), a here-document, or an instruction
/// with fewer than two operands.
fn copy_operands(args: &str) -> Option<(Vec<String>, String)> {
    let json;
    let args = if args.trim_start().starts_with('[') || args.contains(" [") {
        json = args.replace(['[', ']', ',', '"'], " ");
        json.as_str()
    } else {
        args
    };
    let mut operands = Vec::new();
    for token in args.split_whitespace() {
        if token.starts_with("--from=") || token.starts_with("<<") {
            return None;
        }
        if !token.starts_with("--") {
            operands.push(token.trim_matches(['"', '\'']).to_string());
        }
    }
    let dest = operands.pop()?;
    (!operands.is_empty()).then_some((operands, dest))
}

/// A `COPY` source that brings `.socket/vendor/` along: the build context
/// itself, or `.socket` or something under it.
fn holds_vendor_dir(source: &str) -> bool {
    let source = source.trim_start_matches("./").trim_end_matches('/');
    matches!(source, "" | "." | "*" | ".*") || source.starts_with(".socket")
}

/// A `COPY` source that is the project's own Gemfile or its lock, by name
/// or by the usual globs (`Gemfile*`).
fn is_gemfile_pair(source: &str) -> bool {
    matches!(
        source.trim_start_matches("./"),
        "Gemfile"
            | "Gemfile.lock"
            | "Gemfile*"
            | "Gemfile.*"
            | "gems.rb"
            | "gems.locked"
            | "gems.*"
    )
}

/// A `RUN` whose command line, in the shell form or the JSON form, calls
/// `bundle install` (with or without a version selector such as
/// `bundle _2.6.9_ install`).
fn runs_bundle_install(command: &str) -> bool {
    let mut words = command
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&' | '|' | '(' | ')' | '[' | ']' | ',' | '"' | '\''
                )
        })
        .filter(|word| !word.is_empty())
        .peekable();
    while let Some(word) = words.next() {
        if word != "bundle" {
            continue;
        }
        if words.peek().is_some_and(|next| next.starts_with('_')) {
            words.next();
        }
        if words.peek() == Some(&"install") {
            return true;
        }
    }
    false
}

/// The `COPY` that puts `.socket/vendor/` beside a Gemfile copied to `dest`
/// (a directory such as `./` or `/app/`, or the path of the Gemfile itself
/// when one file was copied).
fn vendor_copy_line(dest: &str) -> String {
    let dir = match dest {
        "." | "./" => "./",
        _ if dest.ends_with('/') => dest,
        // One file copied to a file path: its directory.
        _ => match dest.rfind('/') {
            Some(slash) => &dest[..=slash],
            None => "./",
        },
    };
    format!("COPY {VENDOR_DIR} {dir}{VENDOR_DIR}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const COPY_HERE: &str = "COPY .socket/vendor ./.socket/vendor";

    #[test]
    fn the_rails_gem_layer_lacks_the_vendor_copy() {
        // The Dockerfile `rails new` writes (Rails 7.1 to 8).
        let dockerfile = "# syntax=docker/dockerfile:1\n\
            ARG RUBY_VERSION=3.3.6\n\
            FROM docker.io/library/ruby:$RUBY_VERSION-slim AS base\n\
            WORKDIR /rails\n\
            FROM base AS build\n\
            # Install application gems\n\
            COPY Gemfile Gemfile.lock vendor ./\n\
            RUN bundle install && \\\n    \
                rm -rf ~/.bundle/ \"${BUNDLE_PATH}\"/ruby/*/cache && \\\n    \
                bundle exec bootsnap precompile --gemfile\n\
            COPY . .\n";
        assert_eq!(missing_vendor_copy(dockerfile).as_deref(), Some(COPY_HERE));
    }

    #[test]
    fn every_spelling_of_the_pair_copy_is_seen() {
        for copy in [
            "COPY Gemfile Gemfile.lock ./",
            "copy Gemfile Gemfile.lock .",
            "COPY Gemfile* ./",
            "COPY ./Gemfile ./Gemfile.lock ./",
            "COPY --chown=app:app Gemfile Gemfile.lock ./",
            "COPY --link Gemfile.lock ./",
            "COPY [\"Gemfile\", \"Gemfile.lock\", \"./\"]",
            "ADD Gemfile Gemfile.lock ./",
            "COPY gems.rb gems.locked ./",
            "COPY Gemfile Gemfile.lock \\\n     ./",
            "COPY .ruby-version Gemfile Gemfile.lock ./",
        ] {
            let dockerfile = format!("FROM ruby\r\n{copy}\r\nRUN bundle install\r\n");
            assert_eq!(
                missing_vendor_copy(&dockerfile).as_deref(),
                Some(COPY_HERE),
                "{copy}"
            );
        }
    }

    #[test]
    fn every_spelling_of_the_install_is_seen() {
        for run in [
            "RUN bundle install",
            "RUN bundle install --jobs 4 --retry 3",
            "RUN gem install bundler && bundle install",
            "RUN bundle config set --local without development && bundle install",
            "RUN bundle _2.6.9_ install",
            "RUN --mount=type=cache,target=/usr/local/bundle/cache bundle install",
            "RUN [\"bundle\", \"install\"]",
            "RUN sh -c 'bundle install'",
            "RUN (bundle check || bundle install)",
        ] {
            let dockerfile = format!("FROM ruby\nCOPY Gemfile Gemfile.lock ./\n{run}\n");
            assert!(missing_vendor_copy(&dockerfile).is_some(), "{run}");
        }
    }

    #[test]
    fn the_copy_line_follows_the_gemfile_destination() {
        for (dest, copy) in [
            ("/app/", "COPY .socket/vendor /app/.socket/vendor"),
            (
                "/app/Gemfile.lock",
                "COPY .socket/vendor /app/.socket/vendor",
            ),
            ("Gemfile.lock", COPY_HERE),
            ("$APP_HOME/", "COPY .socket/vendor $APP_HOME/.socket/vendor"),
        ] {
            let dockerfile = format!("FROM ruby\nCOPY Gemfile.lock {dest}\nRUN bundle install\n");
            assert_eq!(missing_vendor_copy(&dockerfile).as_deref(), Some(copy));
        }
    }

    #[test]
    fn a_stage_that_has_the_vendor_dir_is_left_alone() {
        for dockerfile in [
            // The whole context first.
            "FROM ruby\nCOPY . .\nRUN bundle install\n",
            "FROM ruby\nCOPY . /app\nRUN bundle install\n",
            "FROM ruby\nADD ./ /app/\nRUN bundle install\n",
            // The fix, before or after the pair.
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nCOPY .socket/vendor ./.socket/vendor\nRUN bundle install\n",
            "FROM ruby\nCOPY .socket ./.socket\nCOPY Gemfile Gemfile.lock ./\nRUN bundle install\n",
            // A bind mount of the context for the install.
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN --mount=type=bind,target=/src bundle install\n",
            // No install from the pair alone.
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nCOPY . .\nRUN bundle install\n",
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN bundle exec rake -T\n",
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN gem install rails\n",
            "FROM ruby\nRUN bundle install\n",
            // Another project's Gemfile, or one from another stage.
            "FROM ruby\nCOPY docs/Gemfile docs/Gemfile.lock ./\nRUN bundle install\n",
            "FROM ruby\nCOPY --from=deps /app/Gemfile /app/Gemfile.lock ./\nRUN bundle install\n",
            // Not a Dockerfile, and a commented-out layer.
            "",
            "FROM ruby\n# COPY Gemfile Gemfile.lock ./\n# RUN bundle install\n",
        ] {
            assert_eq!(missing_vendor_copy(dockerfile), None, "{dockerfile}");
        }
    }

    #[test]
    fn each_stage_is_judged_by_itself() {
        // The pair of an earlier stage is not in a later one.
        let later = "FROM ruby AS deps\nCOPY Gemfile Gemfile.lock ./\n\
                     FROM ruby\nCOPY . .\nRUN bundle install\n";
        assert_eq!(missing_vendor_copy(later), None);
        // A full copy in an earlier stage does not cover a later gem layer.
        let earlier = "FROM node AS assets\nCOPY . .\n\
                       FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN bundle install\n";
        assert_eq!(missing_vendor_copy(earlier).as_deref(), Some(COPY_HERE));
    }

    #[test]
    fn the_step_names_the_file_and_the_copy() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(gem_layer_step(tmp.path()), None);
        std::fs::write(
            tmp.path().join("Containerfile"),
            "FROM ruby\nCOPY Gemfile Gemfile.lock /app/\nRUN bundle install\n",
        )
        .unwrap();
        let step = gem_layer_step(tmp.path()).unwrap();
        assert!(
            step.starts_with("Containerfile runs `bundle install`")
                && step.contains("`COPY .socket/vendor /app/.socket/vendor`"),
            "{step}"
        );
        // A directory named Dockerfile is not read.
        std::fs::create_dir(tmp.path().join("Dockerfile")).unwrap();
        assert!(gem_layer_step(tmp.path()).is_some());
    }
}
