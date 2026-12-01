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
//! one line of advice, and stays silent when it cannot tell: any copy of
//! the build context or of `.socket` counts as bringing the vendored gems,
//! wherever it puts them, and a `RUN` with a bind mount or one that sets
//! `BUNDLE_GEMFILE` is not judged.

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
    // Per stage: where the Gemfile pair was copied to, and whether
    // something that holds the vendored gems has been. A stage built on an
    // earlier one (`FROM base AS build`) starts from what that one held.
    let mut stages: std::collections::HashMap<String, (Option<String>, bool)> =
        std::collections::HashMap::new();
    let mut stage_name: Option<String> = None;
    let mut pair_dest: Option<String> = None;
    let mut vendor_copied = false;
    for instruction in instructions(dockerfile) {
        let (keyword, args) = match instruction.split_once(char::is_whitespace) {
            Some((keyword, args)) => (keyword, args.trim()),
            None => (instruction.as_str(), ""),
        };
        match keyword.to_ascii_uppercase().as_str() {
            "FROM" => {
                if let Some(name) = stage_name.take() {
                    stages.insert(name, (pair_dest.take(), vendor_copied));
                }
                let mut words = args
                    .split_whitespace()
                    .filter(|word| !word.starts_with("--"))
                    .map(str::to_ascii_lowercase);
                let base = words.next().unwrap_or_default();
                (pair_dest, vendor_copied) = stages.get(&base).cloned().unwrap_or_default();
                if words.next().as_deref() == Some("as") {
                    stage_name = words.next();
                }
            }
            "COPY" | "ADD" => {
                let Some((sources, dest)) = copy_operands(args) else {
                    continue;
                };
                if sources.iter().any(|source| holds_vendor_dir(source)) {
                    vendor_copied = true;
                } else if sources.iter().any(|source| is_gemfile_pair(source)) {
                    pair_dest = Some(gemfile_dir(&dest, sources.len()));
                }
            }
            "RUN" => {
                // A bind mount can bring the whole build context in for
                // this one step: what it holds is not read here.
                // Nor is an install that names its Gemfile: it may not be
                // the copied one.
                if args.contains("type=bind") || args.contains("BUNDLE_GEMFILE=") {
                    continue;
                }
                if runs_bundle_install(args) && !vendor_copied {
                    if let Some(dir) = &pair_dest {
                        return Some(format!("COPY {VENDOR_DIR} {dir}{VENDOR_DIR}"));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// The instructions of a Dockerfile: comment and blank lines dropped, a
/// line ending in the default escape (`\`) joined to the next, and the
/// body of a here-document (`RUN <<EOF`) joined to its instruction, one
/// `;` between its lines.
fn instructions(dockerfile: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut lines = dockerfile.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        // A comment line inside a continued instruction is dropped too.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(head) = line.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
            continue;
        }
        current.push_str(line);
        for terminator in heredoc_terminators(&current) {
            for body in lines.by_ref() {
                if body.trim() == terminator {
                    break;
                }
                current.push_str(" ; ");
                current.push_str(body.trim());
            }
        }
        out.push(std::mem::take(&mut current));
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// The terminators of the here-documents an instruction opens (`<<EOF`,
/// `<<-EOF`, `<<"EOF"`), in order.
fn heredoc_terminators(instruction: &str) -> Vec<String> {
    instruction
        .split_whitespace()
        .filter_map(|word| word.split_once("<<"))
        .map(|(_, word)| {
            word.trim_start_matches('-')
                .trim_matches(['"', '\''])
                .to_string()
        })
        .filter(|word| {
            !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .collect()
}

/// The sources and the destination of a `COPY` or `ADD` from the build
/// context, in the shell form or the JSON form. `None` for a copy from
/// another stage or image (`--from=`), a here-document, or an instruction
/// with fewer than two operands.
fn copy_operands(args: &str) -> Option<(Vec<String>, String)> {
    let mut operands = Vec::new();
    let mut rest = args.trim_start();
    // The flags come first, in either form.
    while rest.starts_with("--") {
        let (flag, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if flag.starts_with("--from=") {
            return None;
        }
        rest = tail.trim_start();
    }
    match serde_json::from_str::<Vec<String>>(rest) {
        // The JSON form, which can hold a path with a space.
        Ok(json) if rest.starts_with('[') => operands = json,
        _ => {
            for token in rest.split_whitespace() {
                if token.starts_with("<<") {
                    return None;
                }
                operands.push(token.trim_matches(['"', '\'']).to_string());
            }
        }
    }
    let dest = operands.pop()?;
    (!operands.is_empty()).then_some((operands, dest))
}

/// A `COPY` source that brings the vendored gems along: the build context
/// itself, `.socket`, `.socket/vendor`, or the gem directory or something
/// in it.
fn holds_vendor_dir(source: &str) -> bool {
    let source = source.trim_start_matches("./").trim_end_matches('/');
    matches!(
        source,
        "" | "." | ".socket" | ".socket/vendor" | ".socket/vendor/gem"
    ) || source.starts_with(".socket/vendor/gem/")
}

/// The names a `COPY` source spells the project's own Gemfile or its lock
/// with, the usual glob included. Vendored mode wires this pair only: a
/// `gems.rb` project is refused.
const GEMFILE_PAIR: &[&str] = &["Gemfile", "Gemfile.lock", "Gemfile*", "Gemfile.*"];

/// A `COPY` source that is the project's own Gemfile or its lock.
fn is_gemfile_pair(source: &str) -> bool {
    GEMFILE_PAIR.contains(&source.trim_start_matches("./"))
}

/// A `RUN` whose command line, in the shell form or the JSON form, calls
/// `bundle install` (also as `bin/bundle`, `bundler`, or with a version
/// selector such as `bundle _2.6.9_ install`).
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
        if !matches!(word.rsplit('/').next(), Some("bundle" | "bundler")) {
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

/// The directory a `COPY` of the Gemfile pair to `dest` puts it in, with
/// its trailing `/`. `dest` is a file path only when the one source was
/// copied to a path that ends in a name of the pair (`/app/Gemfile.lock`);
/// anything else is a directory, with or without the slash (`/app`).
fn gemfile_dir(dest: &str, sources: usize) -> String {
    if dest.ends_with('/') {
        return dest.to_string();
    }
    let (parent, last) = match dest.rfind('/') {
        Some(slash) => (&dest[..=slash], &dest[slash + 1..]),
        None => ("./", dest),
    };
    if sources == 1 && is_gemfile_pair(last) {
        return parent.to_string();
    }
    match dest {
        "." => "./".to_string(),
        _ => format!("{dest}/"),
    }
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
            "COPY --chown=app:app [\"Gemfile\", \"Gemfile.lock\", \"./\"]",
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
            "RUN ./bin/bundle install",
            "RUN bundler install",
            "RUN <<EOF\nbundle config set --local deployment true\nbundle install\nEOF",
            "RUN <<-'SH'\n\tset -e\n\tbundle install\n\tSH",
        ] {
            let dockerfile = format!("FROM ruby\nCOPY Gemfile Gemfile.lock ./\n{run}\n");
            assert!(missing_vendor_copy(&dockerfile).is_some(), "{run}");
        }
    }

    #[test]
    fn the_copy_line_follows_the_gemfile_destination() {
        for (dest, copy) in [
            ("/app/", "COPY .socket/vendor /app/.socket/vendor"),
            ("/app", "COPY .socket/vendor /app/.socket/vendor"),
            (
                "/app/Gemfile.lock",
                "COPY .socket/vendor /app/.socket/vendor",
            ),
            ("Gemfile.lock", COPY_HERE),
            (".", COPY_HERE),
            ("$APP_HOME/", "COPY .socket/vendor $APP_HOME/.socket/vendor"),
            ("$APP_HOME", "COPY .socket/vendor $APP_HOME/.socket/vendor"),
        ] {
            let dockerfile = format!("FROM ruby\nCOPY Gemfile.lock {dest}\nRUN bundle install\n");
            assert_eq!(
                missing_vendor_copy(&dockerfile).as_deref(),
                Some(copy),
                "{dest}"
            );
        }
        // Two files go to a directory, whatever it is called.
        let named = "FROM ruby\nCOPY Gemfile Gemfile.lock /srv/Gemfile\nRUN bundle install\n";
        assert_eq!(
            missing_vendor_copy(named).as_deref(),
            Some("COPY .socket/vendor /srv/Gemfile/.socket/vendor")
        );
        // The JSON form keeps a space in the path.
        let spaced =
            "FROM ruby\nCOPY [\"Gemfile\", \"Gemfile.lock\", \"/my app/\"]\nRUN bundle install\n";
        assert_eq!(
            missing_vendor_copy(spaced).as_deref(),
            Some("COPY .socket/vendor /my app/.socket/vendor")
        );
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
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nCOPY .socket/vendor/gem ./.socket/vendor/gem\nRUN bundle install\n",
            // An install that names its Gemfile.
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN BUNDLE_GEMFILE=docs/Gemfile bundle install\n",
            // A project vendored mode refuses.
            "FROM ruby\nCOPY gems.rb gems.locked ./\nRUN bundle install\n",
            // No install from the pair alone.
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nCOPY . .\nRUN bundle install\n",
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN bundle exec rake -T\n",
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN gem install rails\n",
            "FROM ruby\nRUN bundle install\n",
            // Another project's Gemfile, or one from another stage.
            "FROM ruby\nCOPY docs/Gemfile docs/Gemfile.lock ./\nRUN bundle install\n",
            "FROM ruby\nCOPY --from=deps /app/Gemfile /app/Gemfile.lock ./\nRUN bundle install\n",
            // A here-document whose body is not an install, and one that
            // writes a file.
            "FROM ruby\nCOPY Gemfile Gemfile.lock ./\nRUN <<EOF\nbundle exec rake\nEOF\n",
            "FROM ruby\nCOPY <<EOF Gemfile.lock\nRUN bundle install\nEOF\n",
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
    fn a_stage_starts_from_the_stage_it_is_built_on() {
        // The pair copied in the base stage, the install in the next.
        let pair = "FROM ruby AS base\nCOPY Gemfile Gemfile.lock ./\n\
                    FROM --platform=linux/amd64 Base AS build\nRUN bundle install\n";
        assert_eq!(missing_vendor_copy(pair).as_deref(), Some(COPY_HERE));
        // The fix made in the base stage covers the stages built on it.
        let fixed = "FROM ruby AS base\nCOPY .socket/vendor ./.socket/vendor\n\
                     FROM base AS build\nCOPY Gemfile Gemfile.lock ./\nRUN bundle install\n\
                     FROM base\nCOPY Gemfile Gemfile.lock ./\nRUN bundle install\n";
        assert_eq!(missing_vendor_copy(fixed), None);
    }

    #[test]
    fn a_copy_of_another_socket_path_is_not_the_vendored_gems() {
        for copy in [
            "COPY .socket/manifest.json ./.socket/",
            "COPY .socket/blobs ./.socket/blobs",
            "COPY .socket/vendor/npm ./.socket/vendor/npm",
            "COPY .socketrc ./",
            "COPY * ./",
        ] {
            let dockerfile =
                format!("FROM ruby\nCOPY Gemfile Gemfile.lock ./\n{copy}\nRUN bundle install\n");
            assert_eq!(
                missing_vendor_copy(&dockerfile).as_deref(),
                Some(COPY_HERE),
                "{copy}"
            );
        }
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
