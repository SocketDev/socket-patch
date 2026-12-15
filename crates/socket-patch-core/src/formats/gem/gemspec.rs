//! The `DEPENDENCIES` requirement bundler locks for a gem a Gemfile pins
//! exactly, once the Gemfile's `gemspec` directive is taken into account.
//!
//! `gemspec` adds the gemspec's development dependencies to the Gemfile.
//! Bundler 2.7+ merges such a development dependency with a `gem` line for
//! the same gem that FOLLOWS the directive (`Dsl#add_dependency`): the
//! Gemfile dependency carries both requirement lists, and the lock writes
//! the union, sorted the way `Gem::Dependency#to_lock` sorts it
//! (`vuln-gem (>= 0, = 1.0.0)!`). A `gem` line BEFORE the directive keeps
//! its own requirement (the later development dependency is dropped), and
//! bundler < 2.7 never merges. Both pin writers (hosted
//! [`super::hosted::converge_gem_lock_source`], vendored `edit_lock`) lock
//! what bundler derives here, or every frozen install of the pair fails
//! (#985).
//!
//! The gemspec is Ruby; only literal `add_development_dependency` calls
//! are read. A call that cannot be read and names the gem, or names its
//! gem in code (a loop variable, a splat: it may declare any gem, #2548),
//! or a directive whose gemspec cannot be found or read, is reported as an
//! error: the caller cannot know what bundler would lock.

use super::gemfile::{code_of, leading_quoted, split_args};
use super::manifest::code_lines;

/// The `gemspec` files of one directory: `(file name, text)`, the text
/// `None` when the file exists but could not be read. `Err` when the
/// directory itself could not be listed.
pub(crate) type GemspecListing = Result<Vec<(String, Option<String>)>, String>;

/// The synthetic candidate key the hosted planner reads the `gemspec`
/// directives' files from (`hosted::engine::read_candidate_files`): a JSON
/// object mapping each directive's root-relative directory to either its
/// `*.gemspec` files (`{"name.gemspec": text | null}`, `null` when
/// unreadable) or why it could not be listed. Never a path.
pub(crate) const GEMSPECS_KEY: &str = "<socket-patch:gem-gemspecs>";

/// [`GemspecListing`] of `dir` from the candidate files' [`GEMSPECS_KEY`].
pub(crate) fn candidate_listing(
    files: &std::collections::BTreeMap<String, String>,
    dir: &str,
) -> GemspecListing {
    let raw = files
        .get(GEMSPECS_KEY)
        .ok_or_else(|| "the project's gemspecs were not read".to_string())?;
    let listing: serde_json::Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    match listing.get(dir) {
        Some(serde_json::Value::Object(entries)) => Ok(entries
            .iter()
            .map(|(file, text)| (file.clone(), text.as_str().map(str::to_string)))
            .collect()),
        Some(serde_json::Value::String(why)) => Err(why.clone()),
        _ => Err("the directory was not listed".to_string()),
    }
}

/// Whether a directory entry is a gemspec bundler's `gemspec` directive
/// finds (`{,*}.gemspec`: a dotfile only when it is `.gemspec` itself).
pub(crate) fn is_gemspec_file(name: &str) -> bool {
    name == ".gemspec" || (!name.starts_with('.') && name.ends_with(".gemspec"))
}

/// Whether the bundler that wrote `lock` (its `BUNDLED WITH` version) merges
/// a `gemspec` development dependency into a later `gem` line: 2.7+. A lock
/// without the section (bundler < 1.10) or with an unreadable version does
/// not.
pub(crate) fn bundler_merges_dev_dependencies(lock: &str) -> bool {
    let mut lines = lock.lines().map(|l| l.trim_end_matches('\r'));
    let Some(version) = lines
        .by_ref()
        .find(|l| *l == "BUNDLED WITH")
        .and_then(|_| lines.next())
        .map(str::trim)
    else {
        return false;
    };
    let mut parts = version.split('.').map(|p| p.parse::<u32>());
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (2, 7),
        _ => false,
    }
}

/// One `gemspec` directive of a Gemfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GemspecDirective {
    /// 0-based line index.
    pub(crate) line: usize,
    /// The `path:` option, root-relative with `/` separators (`""` for the
    /// Gemfile's own directory).
    pub(crate) dir: String,
    /// The `name:` option.
    pub(crate) name: Option<String>,
}

/// The `gemspec` directives of `gemfile`, in file order. `Err` names the
/// first one whose options cannot be read statically (a non-literal
/// `path:` / `name:`, a `glob:`, an absolute or escaping path).
pub(crate) fn gemspec_directives(gemfile: &str) -> Result<Vec<GemspecDirective>, String> {
    let mut out = Vec::new();
    for (line, text, code) in code_lines(gemfile) {
        let Some(rest) = code.trim_start().strip_prefix("gemspec") else {
            continue;
        };
        // `gemspec`, `gemspec path: "x"`, `gemspec(path: "x")`; never
        // `gemspec_foo` or `gemspecs`.
        if rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let unreadable = || format!("line {}: `{}`", line + 1, text.trim());
        let code = code_of(rest).ok_or_else(unreadable)?.trim();
        let code = code.trim_end_matches(';').trim_end();
        let code = match code.strip_prefix('(') {
            Some(inner) => inner.strip_suffix(')').ok_or_else(unreadable)?,
            None => code,
        };
        let mut directive = GemspecDirective {
            line,
            dir: String::new(),
            name: None,
        };
        if !code.trim().is_empty() {
            for (_, arg) in split_args(code).ok_or_else(unreadable)? {
                let (key, value) = option(arg).ok_or_else(unreadable)?;
                match key {
                    "path" => {
                        let lit = literal(value).ok_or_else(unreadable)?;
                        directive.dir = relative_dir(&lit).ok_or_else(unreadable)?;
                    }
                    "name" => directive.name = Some(literal(value).ok_or_else(unreadable)?),
                    // Only picks the group the dependencies join.
                    "development_group" => {}
                    // `glob:` changes which gemspec files bundler finds.
                    _ => return Err(unreadable()),
                }
            }
        }
        out.push(directive);
    }
    Ok(out)
}

/// `key: value` / `:key => value` / `"key" => value`: `(key, value text)`.
fn option(arg: &str) -> Option<(&str, &str)> {
    let a = arg.trim();
    if let Some((key, rest)) = leading_quoted(a) {
        let value = rest.trim_start().strip_prefix("=>")?;
        return Some((key, value));
    }
    if let Some(sym) = a.strip_prefix(':') {
        let (key, value) = sym.split_once("=>")?;
        return Some((key.trim(), value));
    }
    let (key, value) = a.split_once(':')?;
    let key = key.trim();
    (!key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then_some((key, value))
}

/// A Ruby string literal (`"x"`, `'x'`, `%q<x>`, each optionally
/// `.freeze`d) with no escapes or interpolation: its content.
fn literal(value: &str) -> Option<String> {
    let v = value.trim();
    let v = v.strip_suffix(".freeze").unwrap_or(v).trim_end();
    let content = if let Some((content, rest)) = leading_quoted(v) {
        if !rest.trim().is_empty() || (v.starts_with('"') && content.contains("#{")) {
            return None;
        }
        content
    } else {
        let body = v.strip_prefix("%q").or_else(|| v.strip_prefix("%Q"))?;
        let open = body.chars().next()?;
        let close = match open {
            '<' => '>',
            '{' => '}',
            '(' => ')',
            '[' => ']',
            _ => return None,
        };
        let inner = body[1..].strip_suffix(close)?;
        if inner.contains([open, close]) || inner.contains("#{") {
            return None;
        }
        inner
    };
    (!content.contains('\\')).then(|| content.to_string())
}

/// `path` as a normalized root-relative directory: `""` for `.`, `None`
/// for an absolute path or one that leaves the root.
fn relative_dir(path: &str) -> Option<String> {
    if path.starts_with('/') || path.starts_with('~') || path.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(parts.join("/"))
}

/// A requirement in the spelling `Gem::Requirement#as_list` gives it:
/// `op version`, the operator defaulting to `=`. `None` when it is not a
/// requirement rubygems parses.
fn normalize_requirement(req: &str) -> Option<String> {
    let r = req.trim();
    let (op, version) = ["~>", ">=", "<=", "!=", "=", ">", "<"]
        .iter()
        .find_map(|op| r.strip_prefix(op).map(|v| (*op, v.trim())))
        .unwrap_or(("=", r));
    let valid = !version.is_empty()
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    valid.then(|| format!("{op} {version}"))
}

/// The requirements the gemspec's `add_development_dependency` call on
/// `gem` declares, as `Gem::Requirement#as_list` spells them (`[">= 0"]`
/// for none). `Ok(None)` when no such call names it. `Err` when a call
/// names it but cannot be read (non-literal arguments, a call spanning
/// lines), when several calls disagree, or when no call that can be read
/// names it and some call names its gem in code, not as a literal (a loop
/// variable, a splat): that call may declare any gem (#2548).
pub(crate) fn dev_dependency_requirements(
    gemspec: &str,
    gem: &str,
) -> Result<Option<Vec<String>>, String> {
    let lines: Vec<_> = code_lines(gemspec).collect();
    let mut found: Option<Vec<String>> = None;
    // The first call that may declare any gem.
    let mut undecided: Option<String> = None;
    for (n, (i, text, code)) in lines.iter().enumerate() {
        for (after, plain) in dev_calls(code) {
            // Every literal spelling [`literal`] reads: quoted, or `%q` with
            // any of its bracket pairs.
            let mentions = [
                ('"', '"'),
                ('\'', '\''),
                ('<', '>'),
                ('{', '}'),
                ('(', ')'),
                ('[', ']'),
            ]
            .iter()
            .any(|(open, close)| after.contains(&format!("{open}{gem}{close}")));
            let unreadable = || format!("line {}: `{}`", i + 1, text.trim());
            let Some((name, reqs)) = read_dev_call(after) else {
                if mentions {
                    return Err(unreadable());
                }
                let following = lines[n + 1..]
                    .iter()
                    .map(|(_, _, code)| code.trim())
                    .filter(|code| !code.is_empty());
                // A sent name's arguments follow the string or symbol: its
                // gem is never read.
                let named = match plain {
                    true => first_argument(after, following),
                    false => None,
                };
                match named {
                    // Another gem's call, as far as it was read.
                    Some(name) if name != gem => {}
                    Some(_) => return Err(unreadable()),
                    None => {
                        undecided.get_or_insert_with(|| {
                            format!(
                                "line {} may call `{CALL}` on a gem it does not name as \
                                 one plain string literal: `{}`",
                                i + 1,
                                text.trim()
                            )
                        });
                    }
                }
                continue;
            };
            if name != gem {
                continue;
            }
            let reqs = if reqs.is_empty() {
                vec![">= 0".to_string()]
            } else {
                reqs
            };
            match &found {
                Some(prev) if *prev != reqs => return Err(unreadable()),
                _ => found = Some(reqs),
            }
        }
    }
    match (found, undecided) {
        (None, Some(why)) => Err(why),
        (found, _) => Ok(found),
    }
}

const CALL: &str = "add_development_dependency";

/// Every mention of `add_development_dependency` on one line of code
/// that may be a call: the text that follows the name, and whether the
/// name stands plain (a call's arguments then come first) or as a string
/// or a symbol. Each whole-word mention counts, wherever it stands: a
/// string or a symbol may be sent (`s.send(:add_development_dependency,
/// n)`), and a line cannot always say what is inside a string, so a
/// mention that declares nothing costs a refusal, never a missed
/// dependency. The one mention that is no call is the symbol a
/// `respond_to?` test asks about.
fn dev_calls(code: &str) -> Vec<(&str, bool)> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    code.match_indices(CALL)
        .filter_map(|(at, _)| {
            let (before, after) = (&code[..at], &code[at + CALL.len()..]);
            if before.ends_with(ident) || after.starts_with(|c| ident(c) || c == '?' || c == '!') {
                return None;
            }
            let asked = before.strip_suffix(':').is_some_and(|b| {
                let b = b.trim_end();
                let b = b.strip_suffix('(').unwrap_or(b).trim_end();
                b.ends_with("respond_to?")
            });
            (!asked).then_some((after, !before.ends_with(['"', '\'', ':'])))
        })
        .collect()
}

/// The gem an `add_development_dependency` call that [`read_dev_call`]
/// cannot read names as its first argument, when that argument is one
/// plain string literal and nothing goes on to change it: the literal
/// ends the argument (`"x",`, `(%q<x>.freeze, V)`), the call (`"x")`), the
/// statement (`'x' if COND`, `"x" }`) or the line. `after` is the call's
/// line from the method name on, `following` the lines of code below it:
/// a call that breaks the line before its first argument (after `(`, or
/// with `\`) is read from the next one. `None` when the first argument is
/// anything else: a variable, a splat, an interpolated string, or a
/// literal an operator or a method call goes on to change, on its line or
/// the next.
fn first_argument<'a>(after: &str, mut following: impl Iterator<Item = &'a str>) -> Option<String> {
    fn open(s: &str) -> &str {
        let s = s.trim();
        s.strip_prefix('(').unwrap_or(s).trim_start()
    }
    let mut args = open(after);
    if args.is_empty() || args == "\\" {
        args = open(following.next()?);
    }
    let end = match leading_quoted(args) {
        Some((_, rest)) => args.len() - rest.len(),
        None => {
            let body = args
                .strip_prefix("%q")
                .or_else(|| args.strip_prefix("%Q"))?;
            let close = match body.chars().next()? {
                '<' => '>',
                '{' => '}',
                '(' => ')',
                '[' => ']',
                _ => return None,
            };
            2 + body.find(close)? + 1
        }
    };
    let name = literal(&args[..end])?;
    let rest = &args[end..];
    let rest = rest.strip_prefix(".freeze").unwrap_or(rest).trim_start();
    let word = |w: &str| {
        rest.strip_prefix(w)
            .is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    };
    let ends = if rest.is_empty() {
        // A method chain may go on below (`"a"` / `.sub(…)`).
        !following
            .next()
            .is_some_and(|l| l.starts_with('.') || l.starts_with("&."))
    } else {
        rest.starts_with([',', ')', ';', '}']) || ["if", "unless", "end"].into_iter().any(word)
    };
    ends.then_some(name)
}

/// The arguments of one `add_development_dependency` call written on one
/// line (`"x", "~> 1"`, `("x", [">= 1", "< 2"])`, `(%q<x>.freeze, [">= 0"])`):
/// `(gem name, normalized requirements)`.
fn read_dev_call(after: &str) -> Option<(String, Vec<String>)> {
    let code = code_of(after)?.trim();
    let code = code.trim_end_matches(';').trim_end();
    let code = match code.strip_prefix('(') {
        Some(inner) => inner.strip_suffix(')')?,
        None => code,
    };
    let args = split_args(code)?;
    let mut args = args.into_iter().map(|(_, a)| a.trim());
    let name = literal(args.next()?)?;
    let mut reqs = Vec::new();
    for arg in args {
        if arg.is_empty() {
            // A trailing comma: the call continues on the next line.
            return None;
        }
        match arg.strip_prefix('[') {
            Some(list) => {
                let list = list.strip_suffix(']')?;
                for (_, item) in split_args(list)? {
                    if item.trim().is_empty() {
                        continue;
                    }
                    reqs.push(normalize_requirement(&literal(item)?)?);
                }
            }
            None => reqs.push(normalize_requirement(&literal(arg)?)?),
        }
    }
    Some((name, reqs))
}

/// The requirement list bundler locks, inside the parentheses, for `name`
/// once the Gemfile (as the pin writer leaves it) declares it pinned to
/// exactly `version`: `= 1.0.0`, or `>= 0, = 1.0.0` when bundler 2.7+
/// merges a gemspec development dependency into it. `gemspecs` lists a
/// root-relative directory's `*.gemspec` files. `Err` says why the merge
/// cannot be decided (the caller cannot know what bundler would lock).
pub(crate) fn locked_exact_requirement(
    gemfile: &str,
    lock: &str,
    name: &str,
    version: &str,
    gemspecs: &mut dyn FnMut(&str) -> GemspecListing,
) -> Result<String, String> {
    let exact = format!("= {version}");
    if !bundler_merges_dev_dependencies(lock) {
        return Ok(exact);
    }
    let Some((decl, _, _)) = code_lines(gemfile).find(|(_, _, code)| {
        crate::vendor::gem::gem_declaration_any(code.trim_start()).is_some_and(|d| d.name == name)
    }) else {
        return Ok(exact);
    };
    // Only a directive above the declaration merges into it: bundler
    // drops a development dependency on a gem the Gemfile already
    // declares. The lines from the declaration on are not read, so a
    // directive there that cannot be read refuses nothing.
    let above: String = gemfile.lines().take(decl).flat_map(|l| [l, "\n"]).collect();
    let directives = gemspec_directives(&above)
        .map_err(|why| format!("cannot read the Gemfile's `gemspec` directive ({why})"))?;
    let mut merged: Option<Vec<String>> = None;
    for directive in &directives {
        let shown = if directive.dir.is_empty() {
            ".".to_string()
        } else {
            directive.dir.clone()
        };
        let files = gemspecs(&directive.dir)
            .map_err(|why| format!("cannot list the gemspecs in {shown} ({why})"))?;
        let file = match &directive.name {
            Some(n) => {
                let want = format!("{n}.gemspec");
                files.iter().find(|(f, _)| *f == want)
            }
            None if files.len() == 1 => files.first(),
            None => None,
        }
        .ok_or_else(|| {
            format!(
                "the Gemfile's `gemspec` directive does not name exactly one gemspec in {shown}"
            )
        })?;
        let text = file
            .1
            .as_deref()
            .ok_or_else(|| format!("cannot read {shown}/{}", file.0))?;
        let reqs = dev_dependency_requirements(text, name).map_err(|why| {
            format!(
                "cannot read the development dependency on {name} in {shown}/{} ({why})",
                file.0
            )
        })?;
        if let Some(reqs) = reqs {
            if merged.is_some() {
                return Err(format!(
                    "more than one gemspec declares a development dependency on {name}"
                ));
            }
            merged = Some(reqs);
        }
    }
    Ok(match merged {
        Some(reqs) => merged_exact_requirement(&reqs, version),
        None => exact,
    })
}

/// What a lock says of a development dependency the gemspec's text does
/// not state ([`merge_the_lock_shows`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockedMerge {
    /// The lock's `DEPENDENCIES` entry, as written (`rack (~> 3.1, >= 3)`).
    pub(crate) entry: String,
    /// The requirements the Gemfile's own `gem` line states (`[">= 0"]`
    /// for none).
    pub(crate) stated: Vec<String>,
    /// The requirements of the entry that the line does not state: the
    /// development dependency's, as far as the entry tells them apart.
    pub(crate) merged: Vec<String>,
    /// The entry lacks a requirement of the line, so the lock is behind
    /// the Gemfile, and it still states more requirements than the line:
    /// `merged` may hold what an earlier line stated, a development
    /// dependency's requirements, or both.
    pub(crate) behind: bool,
}

/// The development dependency on `name` that `lock` shows bundler 2.7+
/// merged into the Gemfile's `gem` line, for a gemspec whose text states
/// none (#2644: it may declare one in a file it loads, or by pushing onto
/// `dependencies`). `gemfile` and `lock` are the pair bundler wrote,
/// before any pin. Bundler locks the union of the two requirement lists,
/// so the merge shows as a `DEPENDENCIES` entry that states every
/// requirement of the line and at least one more. An entry that lacks a
/// requirement of the line was written for another Gemfile; one that
/// still states more requirements than the line may hold a merge
/// ([`LockedMerge::behind`]).
///
/// `None` when nothing shows a merge: bundler < 2.7, no `gemspec`
/// directive above the declaration, an entry with a `!` (a source pin, not
/// what bundler made of the requirements), an entry that states what the
/// line states or no more requirements than it, or a line whose
/// requirements are not literals on that one line. A development
/// dependency with the line's own requirement leaves no trace in the lock
/// and is not seen here.
pub(crate) fn merge_the_lock_shows(gemfile: &str, lock: &str, name: &str) -> Option<LockedMerge> {
    if !bundler_merges_dev_dependencies(lock) {
        return None;
    }
    let (line, stated) = code_lines(gemfile).find_map(|(line, _, code)| {
        crate::vendor::gem::gem_declaration_any(code.trim_start())
            .filter(|d| d.name == name)
            .map(|d| (line, declared_requirements(d.rest, d.paren)))
    })?;
    let stated = stated?;
    let above: String = gemfile.lines().take(line).flat_map(|l| [l, "\n"]).collect();
    // A directive that cannot be read is still a directive.
    if gemspec_directives(&above).is_ok_and(|directives| directives.is_empty()) {
        return None;
    }
    let (entry, locked) = locked_requirements(lock, name)?;
    let behind = !stated.iter().all(|req| locked.contains(req));
    if behind && locked.len() <= stated.len() {
        return None;
    }
    let merged: Vec<String> = locked
        .into_iter()
        .filter(|req| !stated.contains(req))
        .collect();
    (!merged.is_empty()).then_some(LockedMerge {
        entry,
        stated,
        merged,
        behind,
    })
}

/// The requirement list bundler locks for the exact pin of `version` once
/// `merged`, a development dependency's requirements, is merged into it:
/// what [`locked_exact_requirement`] answers for a gemspec it can read.
pub(crate) fn merged_exact_requirement(merged: &[String], version: &str) -> String {
    // `Dependency.new(name, gemspec.as_list + gemfile.as_list)`: duplicates
    // dropped, then `to_lock` sorts the spellings and reverses them.
    let mut reqs = merged.to_vec();
    reqs.push(format!("= {version}"));
    reqs.sort();
    reqs.dedup();
    reqs.reverse();
    reqs.join(", ")
}

/// The requirements a `gem` declaration states, as the lock spells them,
/// from the text after the gem's name (`rest`; `paren` for the call form
/// `gem("x", …)`): the string and array arguments before the first
/// option, `[">= 0"]` for none. `None` when one is not a literal, or the
/// declaration goes on past the line.
fn declared_requirements(rest: &str, paren: bool) -> Option<Vec<String>> {
    let code = code_of(rest)?.trim();
    let code = code.trim_end_matches(';').trim_end();
    let code = match paren {
        true => code.strip_suffix(')')?,
        false => code,
    };
    let mut reqs = Vec::new();
    if !code.trim().is_empty() {
        let args = split_args(code.trim_start().strip_prefix(',')?)?;
        for (_, arg) in args {
            let arg = arg.trim();
            if arg.is_empty() {
                // A trailing comma: the declaration continues below.
                return None;
            }
            // `Rack::REQS` is a constant, not the option `Rack:`.
            if option(arg).is_some_and(|(_, value)| !value.starts_with(':')) {
                break;
            }
            let items = match arg.strip_prefix('[') {
                Some(list) => split_args(list.strip_suffix(']')?)?,
                None => vec![(0, arg)],
            };
            for (_, item) in items {
                if !item.trim().is_empty() {
                    reqs.push(locked_spelling(&normalize_requirement(&literal(item)?)?));
                }
            }
        }
    }
    if reqs.is_empty() {
        reqs.push(">= 0".to_string());
    }
    Some(reqs)
}

/// A normalized requirement as a lock states it: `Gem::Version` reads a
/// `-` as `.pre.` (`>= 3.0.0-rc1` locks as `>= 3.0.0.pre.rc1`).
fn locked_spelling(req: &str) -> String {
    req.replace('-', ".pre.")
}

/// The one `DEPENDENCIES` entry of `lock` for `name` that bundler derived
/// from requirements alone (no `!`): the entry as written, and its
/// requirements (`[">= 0"]` for an entry that states none). `None` when
/// the gem has no such entry, or more than one.
fn locked_requirements(lock: &str, name: &str) -> Option<(String, Vec<String>)> {
    let mut in_dependencies = false;
    let mut found = None;
    for line in lock.lines().map(str::trim_end) {
        if !line.starts_with(' ') {
            if !line.is_empty() {
                in_dependencies = line == "DEPENDENCIES";
            }
            continue;
        }
        let Some(entry) = line.strip_prefix("  ").filter(|_| in_dependencies) else {
            continue;
        };
        let reqs = match entry.strip_prefix(name) {
            Some("") => Some(""),
            Some(tail) => tail
                .strip_prefix(" (")
                .and_then(|reqs| reqs.strip_suffix(')')),
            None => None,
        };
        let Some(reqs) = reqs else {
            // Another gem's entry, or this gem's with a `!`.
            if entry.strip_prefix(name).is_some_and(|tail| {
                tail.starts_with('!') || (tail.starts_with(" (") && tail.ends_with('!'))
            }) {
                return None;
            }
            continue;
        };
        if found.is_some() {
            return None;
        }
        let mut list: Vec<String> = reqs
            .split(',')
            .map(|req| req.trim().to_string())
            .filter(|req| !req.is_empty())
            .collect();
        if list.is_empty() {
            list.push(">= 0".to_string());
        }
        found = Some((entry.to_string(), list));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK_27: &str = "DEPENDENCIES\n  mylib!\n  vuln-gem\n\nBUNDLED WITH\n   2.7.2\n";

    fn one(text: &'static str) -> impl FnMut(&str) -> GemspecListing {
        move |dir: &str| {
            assert_eq!(dir, "");
            Ok(vec![("mylib.gemspec".to_string(), Some(text.to_string()))])
        }
    }

    const GEMSPEC: &str = "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
                           s.add_development_dependency \"vuln-gem\"\n  \
                           s.add_development_dependency \"rack\", \">= 3\"\nend\n";

    #[test]
    fn bundler_2_7_and_later_merge() {
        for (version, want) in [
            ("2.6.9", false),
            ("2.7.0", true),
            ("2.7.2", true),
            ("4.0.22", true),
            ("1.17.3", false),
            ("garbage", false),
        ] {
            let lock = format!("DEPENDENCIES\n  rails\n\nBUNDLED WITH\n   {version}\n");
            assert_eq!(bundler_merges_dev_dependencies(&lock), want, "{version}");
            assert_eq!(
                bundler_merges_dev_dependencies(&lock.replace('\n', "\r\n")),
                want,
                "{version} CRLF"
            );
        }
        assert!(!bundler_merges_dev_dependencies("DEPENDENCIES\n  rails\n"));
    }

    /// #985: a gemspec development dependency merges into a later `gem`
    /// line, sorted as bundler's `to_lock` writes it.
    #[test]
    fn merges_a_dev_dependency_declared_before_the_gem_line() {
        let gemfile = "source \"https://rubygems.org\"\n\ngemspec\n\ngroup :development do\n  \
                       source \"https://patch.example/x/\" do\n    gem \"vuln-gem\", \"1.0.0\"\n  \
                       end\nend\n";
        let got =
            locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut one(GEMSPEC));
        assert_eq!(got.as_deref(), Ok(">= 0, = 1.0.0"));
        let gemfile =
            "source \"https://rubygems.org\"\ngemspec\ngem \"rack\", \"3.2.7\", path: \"v\"\n";
        let got = locked_exact_requirement(gemfile, LOCK_27, "rack", "3.2.7", &mut one(GEMSPEC));
        assert_eq!(got.as_deref(), Ok(">= 3, = 3.2.7"));
    }

    #[test]
    fn keeps_the_exact_pin_when_bundler_does_not_merge() {
        let mut never = |_: &str| -> GemspecListing { panic!("not listed") };
        // Bundler < 2.7.
        let gemfile = "gemspec\ngem \"vuln-gem\", \"1.0.0\"\n";
        let lock = LOCK_27.replace("2.7.2", "2.6.9");
        assert_eq!(
            locked_exact_requirement(gemfile, &lock, "vuln-gem", "1.0.0", &mut never).as_deref(),
            Ok("= 1.0.0")
        );
        // The `gem` line comes first: bundler keeps it unmerged.
        let gemfile = "gem \"vuln-gem\", \"1.0.0\"\ngemspec\n";
        assert_eq!(
            locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut never).as_deref(),
            Ok("= 1.0.0")
        );
        // No `gemspec` directive at all.
        let gemfile = "gem \"vuln-gem\", \"1.0.0\"\n# gemspec\n";
        assert_eq!(
            locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut never).as_deref(),
            Ok("= 1.0.0")
        );
        // The gemspec has no development dependency on it (a runtime one is
        // never merged).
        let gemfile = "gemspec\ngem \"puma\", \"6.0.0\"\n";
        let runtime = "Gem::Specification.new do |s|\n  s.add_dependency \"puma\"\nend\n";
        assert_eq!(
            locked_exact_requirement(gemfile, LOCK_27, "puma", "6.0.0", &mut one(runtime))
                .as_deref(),
            Ok("= 6.0.0")
        );
    }

    #[test]
    fn a_dev_dependency_pinned_to_the_same_version_is_not_repeated() {
        let gemfile = "gemspec\ngem \"vuln-gem\", \"1.0.0\"\n";
        let spec = "s.add_development_dependency(\"vuln-gem\", \"1.0.0\")\n";
        assert_eq!(
            locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut one(spec))
                .as_deref(),
            Ok("= 1.0.0")
        );
    }

    #[test]
    fn reads_the_directive_options() {
        let gemfile = "gemspec path: \"gems/core\", name: \"core\"\ngem \"vuln-gem\", \"1.0.0\"\n";
        let mut listing = |dir: &str| -> GemspecListing {
            assert_eq!(dir, "gems/core");
            Ok(vec![
                ("other.gemspec".to_string(), Some(String::new())),
                (
                    "core.gemspec".to_string(),
                    Some("spec.add_development_dependency 'vuln-gem', '~> 1.0', '< 2'\n".into()),
                ),
            ])
        };
        assert_eq!(
            locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut listing)
                .as_deref(),
            Ok("~> 1.0, = 1.0.0, < 2")
        );
        assert_eq!(
            gemspec_directives(
                "gemspec(:path => './x/../y', \"name\" => 'n', development_group: :dev)\n"
            ),
            Ok(vec![GemspecDirective {
                line: 0,
                dir: "y".into(),
                name: Some("n".into())
            }])
        );
        assert_eq!(gemspec_directives("gemspec_helper\ngemspecs\n"), Ok(vec![]));
        for bad in [
            "gemspec path: ROOT\n",
            "gemspec path: \"../up\"\n",
            "gemspec path: \"/abs\"\n",
            "gemspec glob: \"*.spec\"\n",
            "gemspec path: \"#{x}\"\n",
        ] {
            assert!(gemspec_directives(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_generated_and_bracketed_dev_dependencies() {
        let spec = "s.add_development_dependency(%q<vuln-gem>.freeze, [\">= 0.5\", \"< 2\"])\n";
        assert_eq!(
            dev_dependency_requirements(spec, "vuln-gem"),
            Ok(Some(vec![">= 0.5".into(), "< 2".into()]))
        );
        // `if respond_to?` branches repeat the same call.
        let spec = "if x\n  s.add_development_dependency(%q<v>, [\"1.0\"])\nelse\n  \
                    s.add_development_dependency(%q<v>, [\"= 1.0\"])\nend\n";
        assert_eq!(
            dev_dependency_requirements(spec, "v"),
            Ok(Some(vec!["= 1.0".into()]))
        );
        assert_eq!(dev_dependency_requirements(spec, "other"), Ok(None));
        // Commented out.
        assert_eq!(
            dev_dependency_requirements("# s.add_development_dependency \"v\", \"x\"\n", "v"),
            Ok(None)
        );
    }

    /// #2548: a call that names its gem in code (a loop variable, a splat,
    /// an argument on the next line) may declare any gem, so no gem the
    /// gemspec does not settle with a readable call can be decided.
    #[test]
    fn a_dev_dependency_call_that_names_no_gem_leaves_every_gem_undecided() {
        let gemfile = "gemspec\ngem \"rack\", \"3.1.8\"\n";
        for spec in [
            "{ \"rack\" => \"~> 3.0\" }.each { |n, v| spec.add_development_dependency n, v }\n",
            "%w[rack].each { |g| spec.add_development_dependency g }\n",
            "dev.each do |name, reqs|\n  spec.add_development_dependency(name, *reqs)\nend\n",
            "spec.add_development_dependency(\n  \"rack\", \"~> 3.0\"\n)\n",
            "spec.add_development_dependency \\\n  \"rack\", \"~> 3.0\"\n",
            "spec.add_development_dependency(\n  # the web server interface\n\n  NAME, \"~> 3.0\"\n)\n",
            "spec.add_development_dependency(*[\"rack\", \"~> 3.0\"])\n",
            "spec.add_development_dependency(*RACK)\n",
            "spec.add_development_dependency \"#{prefix}ck\", \"~> 3.0\"\n",
            "spec.add_development_dependency %Q<ra#{x}>\n",
            "spec.add_development_dependency(\n",
            "spec.add_development_dependency \"ra\" + \"ck\"\n",
            "spec.add_development_dependency(\"ra\" \"ck\", \"~> 3.0\")\n",
            "spec.add_development_dependency \"rake\".sub(\"ke\", \"ck\")\n",
            "spec.add_development_dependency %q|rack|\n",
            "spec.send(:add_development_dependency, name)\n",
            "spec.public_send :add_development_dependency, *dep\n",
        ] {
            assert!(
                dev_dependency_requirements(spec, "rack").is_err(),
                "{spec}"
            );
            let text: &'static str = Box::leak(spec.to_string().into_boxed_str());
            let got = locked_exact_requirement(gemfile, LOCK_27, "rack", "3.1.8", &mut one(text));
            assert!(got.is_err(), "{spec}: {got:?}");
        }
        // The error names the line that could not be read.
        let spec = "s.name = \"mylib\"\n%w[rack].each { |g| s.add_development_dependency g }\n";
        let why = dev_dependency_requirements(spec, "rack").unwrap_err();
        assert!(
            why.contains("line 2") && why.contains("%w[rack].each"),
            "{why}"
        );
        // Every call on a line is read: one that names another gem, or a
        // `respond_to?` test, does not answer for the call beside it.
        for spec in [
            "s.add_development_dependency \"rake\"; DEV.each { |g| s.add_development_dependency g }\n",
            "if s.respond_to?(:add_development_dependency) then s.add_development_dependency(n) end\n",
            "s.respond_to?(:add_development_dependency) ? s.add_development_dependency(*d) : nil\n",
            "x.respond_to?(:y); s.send(:add_development_dependency, n)\n",
            "s.description = 'it''s'; s.add_development_dependency n\n",
            "puts \"don't\"; s::add_development_dependency n\n",
            "s.summary = \"an unclosed quote; s.add_development_dependency n\n",
            // A string or a symbol may be sent, and what a line holds in a
            // string is not always knowable: every mention counts.
            "s.__send__(:add_development_dependency, n)\n",
            "s.__send__(:add_development_dependency, \"rack\", \">= 3\")\n",
            "s.send(\"add_development_dependency\", \"rack\", \">= 3\")\n",
            "s.send(\"add_development_dependency\", n)\n",
            "DEPS.each { |d| s.send(\"add_development_dependency\", *d.split(\", \")) }\n",
            "s.send('add_development_dependency', *line.split(','))\n",
            "s.send :add_development_dependency, \"rake\", RAKE\n",
            "s.send(\n  :add_development_dependency, \"rack\", \">= 3\")\n",
            "s.summary = %q{don't}; s.add_development_dependency n; s.license = %q{it's}\n",
            "s.summary = %q{don't}; s.add_development_dependency \"rack\", R; s.license = %q{it's}\n",
            "s.post_install_message = \"moved out of add_development_dependency\"\n",
            "s.methods.include?(:add_development_dependency)\n",
            // A literal that an operator or a method call goes on to change.
            "s.add_development_dependency \"rake\" && NAME\n",
            "s.add_development_dependency \"rake\"&.sub(\"ke\", \"ck\")\n",
            "s.add_development_dependency(\"rake\"\n  .sub(\"ke\", \"ck\"))\n",
            "s.add_development_dependency(\n  \"rake\"\n  .sub(\"ke\", \"ck\"))\n",
            "s.add_development_dependency \"rake\" =~ /x/ ? A : B\n",
        ] {
            assert!(
                dev_dependency_requirements(spec, "rack").is_err(),
                "{spec}"
            );
        }
        // A call on the gem beside a `respond_to?` test is found, and
        // reported as the call that could not be read.
        for spec in [
            "if s.respond_to?(:add_development_dependency) then \
             s.add_development_dependency(\"rack\", \">= 3\") end\n",
            "s.add_development_dependency(\"rack\", \">= 3\") if \
             s.respond_to?(:add_development_dependency)\n",
        ] {
            let why = dev_dependency_requirements(spec, "rack").unwrap_err();
            assert!(why.starts_with("line 1: `"), "{spec}: {why}");
        }
    }

    /// A call the reader cannot read whose first argument is a literal
    /// naming another gem says nothing about this one, on its own line or
    /// on the line after the opening parenthesis; neither does a
    /// `respond_to?` test of the method.
    #[test]
    fn an_unreadable_call_naming_another_gem_is_skipped() {
        for spec in [
            "s.add_development_dependency \"rake\",\n  \"~> 13.0\"\n",
            "s.add_development_dependency \"rake\", RAKE_VERSION\n",
            "s.add_development_dependency(\n  \"rake\", \"~> 13.0\"\n)\n",
            "s.add_development_dependency(\n  # the build tool\n\n  %q<rake>.freeze, RAKE\n)\n",
            "s.add_development_dependency \\\n  'rake', RAKE\n",
            "if s.respond_to? :add_development_dependency then\n  \
             s.add_development_dependency(%q<rake>, [\">= 0\"])\nend\n",
            "if s.respond_to?(:add_development_dependency)\nend\n",
            "s.add_development_dependency \"rake\" if RUBY_VERSION >= \"3\"\n",
            "s.add_development_dependency(\"rake\".freeze, *RAKE) unless ENV[\"CI\"]\n",
            "DEV.each { s.add_development_dependency \"rake\" }\n",
            "if dev then s.add_development_dependency 'rake', RAKE end\n",
            // Part of a longer name.
            "add_development_dependency_group = nil\n",
            "s.my_add_development_dependency n\n",
        ] {
            assert_eq!(
                dev_dependency_requirements(spec, "rack"),
                Ok(None),
                "{spec}"
            );
        }
        // The gem named on the line after the parenthesis is this one: the
        // call declares it, and its requirements were not read.
        let spec = "s.add_development_dependency(\n  'rack', \"~> 3.0\"\n)\n";
        assert!(dev_dependency_requirements(spec, "rack").is_err());
    }

    /// A readable call for the gem settles it, whatever else the gemspec
    /// loops over.
    #[test]
    fn a_readable_call_settles_the_gem_beside_an_unreadable_one() {
        let spec = "s.add_development_dependency \"rack\", \"~> 3.0\"\n\
                    %w[rake rspec].each { |g| s.add_development_dependency g }\n";
        assert_eq!(
            dev_dependency_requirements(spec, "rack"),
            Ok(Some(vec!["~> 3.0".into()]))
        );
        assert!(dev_dependency_requirements(spec, "rake").is_err());
    }

    /// Only a directive above the `gem` line merges into it, so a
    /// directive below it is not read at all: declaring the gem above
    /// `gemspec` is the remedy whatever the directive or its gemspec says.
    #[test]
    fn a_directive_below_the_gem_line_is_never_read() {
        let mut never = |_: &str| -> GemspecListing { panic!("not listed") };
        for gemfile in [
            "gem \"rack\", \"3.1.8\"\ngemspec path: ROOT\n",
            "gem \"rack\", \"3.1.8\"\ngemspec glob: \"*.spec\"\n",
            "gem \"rack\", \"3.1.8\"\r\ngemspec path: \"../up\"\r\n",
        ] {
            assert_eq!(
                locked_exact_requirement(gemfile, LOCK_27, "rack", "3.1.8", &mut never).as_deref(),
                Ok("= 3.1.8"),
                "{gemfile}"
            );
        }
        // The lines above keep their heredocs and comment blocks whole.
        let gemfile =
            "X = <<~RUBY\n  gemspec path: ROOT\nRUBY\n=begin\ngemspec glob: \"*\"\n=end\n\
                       gem \"rack\", \"3.1.8\"\ngemspec path: ROOT\n";
        assert_eq!(
            locked_exact_requirement(gemfile, LOCK_27, "rack", "3.1.8", &mut never).as_deref(),
            Ok("= 3.1.8")
        );
        // Above it, an unreadable directive is still an error.
        let gemfile = "gemspec path: ROOT\ngem \"rack\", \"3.1.8\"\n";
        assert!(locked_exact_requirement(gemfile, LOCK_27, "rack", "3.1.8", &mut never).is_err());
    }

    #[test]
    fn begin_blocks_heredocs_and_end_data_are_not_code() {
        let gemfile =
            "=begin\ngemspec path: \"old\"\n=end\nX = <<~RUBY\n  gemspec path: ROOT\nRUBY\n\
                       gemspec path: \"core\"\n__END__\ngemspec glob: \"*\"\n";
        assert_eq!(
            gemspec_directives(gemfile),
            Ok(vec![GemspecDirective {
                line: 6,
                dir: "core".into(),
                name: None
            }])
        );
        let spec = "=begin\n  s.add_development_dependency \"vuln-gem\", \"~> 2\"\n=end\n\
                    DOC = <<-EOS\n  s.add_development_dependency \"vuln-gem\", VERSION\n  EOS\n";
        assert_eq!(dev_dependency_requirements(spec, "vuln-gem"), Ok(None));
        // A `gem` line inside a `=begin` block is not the declaration the
        // directive must precede.
        let gemfile =
            "=begin\ngem \"vuln-gem\", \"0.9\"\n=end\ngemspec\ngem \"vuln-gem\", \"1.0.0\"\n";
        let got =
            locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut one(GEMSPEC));
        assert_eq!(got.as_deref(), Ok(">= 0, = 1.0.0"));
    }

    #[test]
    fn an_unreadable_dev_dependency_or_gemspec_is_an_error() {
        let gemfile = "gemspec\ngem \"vuln-gem\", \"1.0.0\"\n";
        for spec in [
            "s.add_development_dependency \"vuln-gem\", VERSION\n",
            "s.add_development_dependency \"vuln-gem\",\n  \"~> 1.0\"\n",
            "s.add_development_dependency \"vuln-gem\", \"~> 1\"\ns.add_development_dependency \"vuln-gem\", \"~> 2\"\n",
            "s.add_development_dependency(%q(vuln-gem), VERSION)\n",
            "s.add_development_dependency(%q[vuln-gem].freeze, [VERSION])\n",
        ] {
            let text: &'static str = Box::leak(spec.to_string().into_boxed_str());
            assert!(
                locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut one(text))
                    .is_err(),
                "{spec}"
            );
        }
        for listing in [
            Ok(vec![]),
            Ok(vec![
                ("a.gemspec".to_string(), Some(String::new())),
                ("b.gemspec".to_string(), Some(String::new())),
            ]),
            Ok(vec![("a.gemspec".to_string(), None)]),
            Err("denied".to_string()),
        ] {
            let mut f = |_: &str| listing.clone();
            assert!(
                locked_exact_requirement(gemfile, LOCK_27, "vuln-gem", "1.0.0", &mut f).is_err(),
                "{listing:?}"
            );
        }
    }

    /// #2644: the lock bundler wrote shows a development dependency the
    /// gemspec's text does not state, as an entry with every requirement
    /// of the Gemfile's line and at least one more.
    #[test]
    fn the_lock_shows_a_merge_the_gemspec_text_does_not() {
        let gemfile = |rack: &str| format!("source \"https://rubygems.org\"\ngemspec\n{rack}\n");
        let lock = |entry: &str| {
            format!(
                "GEM\n  specs:\n    rack (3.2.6)\n\nDEPENDENCIES\n  mylib!\n  {entry}\n  \
                 rack-test (~> 2.0, >= 1)\n\nBUNDLED WITH\n   2.7.2\n"
            )
        };
        let shown = |rack: &str, entry: &str| {
            let (gemfile, lock) = (gemfile(rack), lock(entry));
            let shown = merge_the_lock_shows(&gemfile, &lock, "rack");
            assert_eq!(
                merge_the_lock_shows(
                    &gemfile.replace('\n', "\r\n"),
                    &lock.replace('\n', "\r\n"),
                    "rack"
                ),
                shown,
                "{rack} / {entry} CRLF"
            );
            shown.map(|m| {
                assert_eq!(m.entry, entry);
                assert!(!m.behind, "{rack} / {entry}");
                (m.stated.join(", "), m.merged.join(", "))
            })
        };
        let merge = |stated: &str, merged: &str| Some((stated.to_string(), merged.to_string()));
        for (rack, entry, want) in [
            (
                "gem \"rack\", \"~> 3.1\"",
                "rack (~> 3.1, >= 3)",
                merge("~> 3.1", ">= 3"),
            ),
            (
                "gem 'rack', '~>3.1', require: false # dev",
                "rack (~> 3.1, >= 0)",
                merge("~> 3.1", ">= 0"),
            ),
            (
                "gem \"rack\", \"3.2.6\";",
                "rack (~> 3.0, = 3.2.6)",
                merge("= 3.2.6", "~> 3.0"),
            ),
            (
                "gem \"rack\"",
                "rack (~> 3.0, >= 0)",
                merge(">= 0", "~> 3.0"),
            ),
            (
                "gem \"rack\", :require => false",
                "rack (~> 3.0, >= 0)",
                merge(">= 0", "~> 3.0"),
            ),
            (
                "gem(\"rack\", [\">= 3.1\", \"< 4\"], group: :test)",
                "rack (>= 3.1, >= 3, < 4)",
                merge(">= 3.1, < 4", ">= 3"),
            ),
            (
                "gem \"rack\", \">= 3.1\", \"< 4\"",
                "rack (~> 3.2, >= 3.1, < 4)",
                merge(">= 3.1, < 4", "~> 3.2"),
            ),
            (
                "gem \"rack\", \">= 3.2.0-rc1\"",
                "rack (>= 3.2.0.pre.rc1, >= 3)",
                merge(">= 3.2.0.pre.rc1", ">= 3"),
            ),
            // The entry states what the line states.
            ("gem \"rack\", \"~> 3.1\"", "rack (~> 3.1)", None),
            ("gem \"rack\"", "rack", None),
            (
                "gem \"rack\", \">= 3.1\", \"< 4\"",
                "rack (>= 3.1, < 4)",
                None,
            ),
            (
                "gem \"rack\", \">= 3.2.0-rc1\"",
                "rack (>= 3.2.0.pre.rc1)",
                None,
            ),
            // A lock behind the Gemfile that states no more requirements
            // than the line says nothing of a merge.
            ("gem \"rack\", \"~> 3.2\"", "rack (~> 3.1)", None),
            ("gem \"rack\", \"~> 3.2\"", "rack", None),
            (
                "gem \"rack\", \">= 3.2\", \"< 4\"",
                "rack (>= 3.1, < 4)",
                None,
            ),
            // A source pin is not what bundler made of the requirements.
            ("gem \"rack\", \"~> 3.1\"", "rack (~> 3.1, >= 3)!", None),
            ("gem \"rack\"", "rack!", None),
            // Requirements that are not literals on the one line.
            ("gem \"rack\", RACK", "rack (~> 3.1, >= 3)", None),
            ("gem \"rack\", *RACK", "rack (~> 3.1, >= 3)", None),
            (
                "gem \"rack\", Rack::REQS, require: false",
                "rack (~> 3.1, >= 0)",
                None,
            ),
            ("gem \"rack\", \"~> 3.1\",", "rack (~> 3.1, >= 3)", None),
            (
                "gem \"rack\", \"~> 3.1\" if RUBY_VERSION >= \"3\"",
                "rack (~> 3.1, >= 3)",
                None,
            ),
            // The lock has no entry for the gem, or two.
            ("gem \"rack\", \"~> 3.1\"", "puma", None),
            (
                "gem \"rack\", \"~> 3.1\"",
                "rack (~> 3.1, >= 3)\n  rack (~> 3.1, >= 2)",
                None,
            ),
        ] {
            if entry.contains('\n') {
                let (gemfile, lock) = (gemfile(rack), lock(entry));
                assert_eq!(merge_the_lock_shows(&gemfile, &lock, "rack"), None);
                continue;
            }
            assert_eq!(shown(rack, entry), want, "{rack} / {entry}");
        }

        // A lock behind the Gemfile that states more requirements than the
        // line may hold a merge.
        for (rack, entry, rest) in [
            (
                "gem \"rack\", \"~> 3.2\"",
                "rack (~> 3.1, >= 3)",
                "~> 3.1, >= 3",
            ),
            (
                "gem \"rack\", \"~> 3.2\"",
                "rack (~> 3.1, >= 0)",
                "~> 3.1, >= 0",
            ),
            (
                "gem \"rack\", \">= 3.2\", \"< 4\"",
                "rack (>= 3.1, >= 3, < 4)",
                ">= 3.1, >= 3",
            ),
        ] {
            let shown = merge_the_lock_shows(&gemfile(rack), &lock(entry), "rack")
                .unwrap_or_else(|| panic!("{rack} / {entry}"));
            assert!(shown.behind, "{rack} / {entry}");
            assert_eq!(shown.merged.join(", "), rest, "{rack} / {entry}");
        }

        let merged = lock("rack (~> 3.1, >= 3)");
        // A declaration above the directive keeps its own requirement, and
        // a Gemfile with no directive merges nothing.
        for gemfile in [
            "gem \"rack\", \"~> 3.1\"\ngemspec\n",
            "gem \"rack\", \"~> 3.1\"\n",
            "# gemspec\ngem \"rack\", \"~> 3.1\"\n",
            "gemspec\n",
        ] {
            assert_eq!(merge_the_lock_shows(gemfile, &merged, "rack"), None);
        }
        // A directive that cannot be read is still one.
        assert!(merge_the_lock_shows(
            "gemspec path: DIR\ngem \"rack\", \"~> 3.1\"\n",
            &merged,
            "rack"
        )
        .is_some());
        // Bundler < 2.7 never merges.
        assert_eq!(
            merge_the_lock_shows(
                &gemfile("gem \"rack\", \"~> 3.1\""),
                &merged.replace("2.7.2", "2.6.9"),
                "rack"
            ),
            None
        );
        // A spec of the same name in a source section is no entry.
        assert_eq!(
            merge_the_lock_shows(
                &gemfile("gem \"rack\", \"~> 3.1\""),
                "GEM\n  rack (~> 3.1, >= 3)\n\nDEPENDENCIES\n  puma\n\nBUNDLED WITH\n   2.7.2\n",
                "rack"
            ),
            None
        );

        // What bundler locks for the exact pin once the rest is merged in.
        for (merged, want) in [
            (vec![">= 3"], ">= 3, = 3.2.6"),
            (vec!["~> 3.0"], "~> 3.0, = 3.2.6"),
            (vec![">= 0"], ">= 0, = 3.2.6"),
            (vec![">= 3", "< 4"], ">= 3, = 3.2.6, < 4"),
            (vec!["= 3.2.6", ">= 3"], ">= 3, = 3.2.6"),
        ] {
            let merged: Vec<String> = merged.into_iter().map(str::to_string).collect();
            assert_eq!(merged_exact_requirement(&merged, "3.2.6"), want);
        }
    }
}
