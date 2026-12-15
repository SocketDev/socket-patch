//! A line-level reading of Ruby source, as much of the language as a
//! Gemfile needs: which bytes are code (not a string, `%`-literal, regexp,
//! comment, `=begin` block or heredoc body), which words are keywords, and
//! which blocks are open at a point of the file. Shared by the Gemfile
//! declaration model ([`super::declarations`]), the hosted rewriter and the
//! hosted unwind, so all three agree on where a `gem` call starts and ends.

/// The DSL call whose block gives the gems declared in it their source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockSource {
    /// `source "<url>" do`
    Source,
    /// `git "<url>" do`
    Git,
    /// `github "<owner>/<repo>" do`
    Github,
    /// `path "<dir>" do`
    Path,
}

impl BlockSource {
    /// The call's name, as the Gemfile spells it.
    pub(crate) fn word(self) -> &'static str {
        match self {
            BlockSource::Source => "source",
            BlockSource::Git => "git",
            BlockSource::Github => "github",
            BlockSource::Path => "path",
        }
    }
}

/// A Bundler DSL block whose body is evaluated when the Gemfile is read.
/// Only source-selecting blocks change the registry of their children.
#[derive(Clone, Copy)]
enum BlockCall {
    Source(BlockSource),
    Group,
}

impl BlockCall {
    fn of(word: &str) -> Option<Self> {
        match word {
            "source" => Some(Self::Source(BlockSource::Source)),
            "git" => Some(Self::Source(BlockSource::Git)),
            "github" => Some(Self::Source(BlockSource::Github)),
            "path" => Some(Self::Source(BlockSource::Path)),
            "group" => Some(Self::Group),
            _ => None,
        }
    }
}

/// A Ruby construct still open at some point of the manifest.
pub(crate) struct Frame {
    /// The source-selecting call this block belongs to (`source … do`,
    /// `source(…) {`, `git … do`, `github … do`, `path … do`); `None` for
    /// anything else Ruby closes with `end` or `}`: `group … do`, `if`,
    /// `case`, `def`, a hash, ….
    pub(crate) source: Option<BlockSource>,
    /// A Bundler group affects membership, not declaration evaluation.
    pub(crate) group: bool,
    /// Byte offset of the start of the line its statement began on.
    pub(crate) line: usize,
    /// Byte offset of the start of the line holding its opener (the `do`,
    /// `{` or keyword), below `line` when the statement spans lines.
    pub(crate) opener: usize,
}

/// The Ruby constructs still open at byte `at` (a line start) of the
/// manifest, outermost first. A word-level count over each line's code:
/// a construct opened and closed on one line nets out, and a keyword opens
/// one wherever it starts an expression (`v = if …`, `require: case …`,
/// #1476), not only at the start of a line, so its `end` never closes an
/// enclosing block. A `{` opens one that its `}` closes (a brace block or
/// a hash). A statement runs on while a `(` or `[` is open, so a `source(`
/// whose arguments span lines still owns the `do` or `{` that follows its
/// `)` (#1509). A `source` call (or `git`, `github`, `path`: the calls
/// whose block picks its gems' source) counts wherever it starts an
/// expression, as a keyword does (`x = 1; source "…" do`, `… then source
/// "…" do`, #1531). String, `%w[]`, regexp and backtick literals, comments,
/// `=begin` … `=end` blocks and heredoc bodies are not code.
pub(crate) fn block_stack(text: &str, at: usize) -> Vec<Frame> {
    let mut open: Vec<Frame> = Vec::new();
    let mut block_comment = false;
    // Pending heredoc terminators: (identifier, may be indented).
    let mut heredocs: std::collections::VecDeque<(String, bool)> = Default::default();
    // A string or `%`-literal still open at the end of the last line.
    let mut literal: Option<Literal> = None;
    let mut locals = Locals::default();
    // The code the last line left unfinished (a trailing `,`, `\`, `=`,
    // …): only its end matters, to tell what a keyword follows.
    let mut carried = String::new();
    // Open `(`, `[` and hash `{` of the statement.
    let mut depth = 0usize;
    // Each open `{`: a hash (counted in `depth`) or a block (a frame).
    let mut braces: Vec<bool> = Vec::new();
    // A source or group call whose block has not opened yet: the number of brace
    // blocks open around it (a `}` closing one of them ends the call, and
    // only a `do` or `{` at that level is its block), and which call.
    let mut pending_call: Option<(usize, BlockCall)> = None;
    // The call's argument list: (it is open, it has closed or
    // there is none).
    let mut call_args = (false, true);
    let mut statement_line = 0;
    let mut start = 0;
    for raw in text[..at].split_inclusive('\n') {
        let line_start = start;
        start += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        // `=begin` / `=end` start at column 0 and are followed by
        // whitespace or the end of the line (Ruby's own rule).
        let marker = |word: &str| {
            line.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        };
        if block_comment {
            block_comment = !marker("=end");
            continue;
        }
        if let Some((id, indented)) = heredocs.front() {
            let body = if *indented { line.trim_start() } else { line };
            if body == id {
                heredocs.pop_front();
            }
            continue;
        }
        if literal.is_none() && marker("=begin") {
            block_comment = true;
            continue;
        }
        // An open bracket carries only a `source` statement on to its
        // block opener: elsewhere a bracket the masker missed (one in an
        // interpolation) must not swallow the rest of the file.
        let continues =
            literal.is_some() || !carried.is_empty() || (depth > 0 && pending_call.is_some());
        let masked = masked_ruby_code(line, &mut literal, &mut locals);
        heredocs.extend(heredoc_openers(line, &masked, &locals, &text[start..]));
        let masked = masked.trim();
        if !continues {
            depth = 0;
            statement_line = line_start;
            pending_call = None;
            call_args = (false, true);
        }
        for (n, statement) in masked.split(';').enumerate() {
            let lead = if n == 0 { carried.as_str() } else { "" };
            // A top-level `;` starts a new statement, unless it sits in a
            // brace block of the `source` call's own arguments.
            if n > 0 && depth == 0 && pending_call.is_none_or(|(level, _)| braces.len() <= level) {
                statement_line = line_start;
                pending_call = None;
                call_args = (false, true);
            }
            // A `while`/`until`/`for` takes its optional `do` as part of
            // the loop, not as a block of its own.
            let mut loop_do = false;
            // The word after `def` is the method's name (`def begin`).
            let mut method_name = false;
            // The last token closed the `source(…)` argument list.
            let mut after_call = false;
            for (word, start, end) in ruby_tokens(statement) {
                let closed_call = std::mem::take(&mut after_call);
                if is_ident_byte(word.as_bytes()[0]) && std::mem::take(&mut method_name) {
                    continue;
                }
                let expression = || starts_expression(&format!("{lead} {}", &statement[..start]));
                let (opens, call) = match word {
                    // One in a brace block of an outer call's arguments
                    // does not replace that call.
                    "source" | "git" | "github" | "path" | "group"
                        if depth == 0 && pending_call.is_none() && expression() =>
                    {
                        if let (Some(parenthesized), Some(call)) =
                            (source_call_args(&statement[end..]), BlockCall::of(word))
                        {
                            pending_call = Some((braces.len(), call));
                            call_args = (false, !parenthesized);
                        }
                        (false, None)
                    }
                    "(" | "[" => {
                        if depth == 0 && !call_args.1 {
                            call_args.0 = true;
                        }
                        depth += 1;
                        (false, None)
                    }
                    ")" | "]" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && std::mem::take(&mut call_args.0) {
                            call_args.1 = true;
                            after_call = true;
                        }
                        (false, None)
                    }
                    // A hash literal, part of the statement.
                    "{" if expression() && !statement[..start].trim_end().ends_with("->") => {
                        braces.push(true);
                        depth += 1;
                        (false, None)
                    }
                    // A brace block binds to the call before it, so only
                    // the one right after `source(…)` is the source's.
                    "{" => {
                        braces.push(false);
                        let source = closed_call
                            .then(|| take_call(&mut pending_call, braces.len() - 1))
                            .flatten();
                        (true, source)
                    }
                    "}" => {
                        match braces.pop() {
                            Some(true) => depth = depth.saturating_sub(1),
                            Some(false) => {
                                open.pop();
                                // A `source` call inside the block ends with it.
                                if pending_call.is_some_and(|(level, _)| braces.len() < level) {
                                    pending_call = None;
                                }
                            }
                            None => {}
                        }
                        (false, None)
                    }
                    "do" => {
                        let opens = !std::mem::take(&mut loop_do);
                        let source = (opens && depth == 0)
                            .then(|| take_call(&mut pending_call, braces.len()))
                            .flatten();
                        (opens, source)
                    }
                    "if" | "unless" => (expression(), None),
                    "while" | "until" => {
                        let opens = expression();
                        loop_do |= opens;
                        (opens, None)
                    }
                    "for" => {
                        loop_do = true;
                        (true, None)
                    }
                    "def" => {
                        method_name = true;
                        (!endless_def(&statement[end..]), None)
                    }
                    "case" | "begin" | "class" | "module" => (true, None),
                    "end" => {
                        open.pop();
                        (false, None)
                    }
                    _ => (false, None),
                };
                if opens {
                    open.push(Frame {
                        source: match call {
                            Some(BlockCall::Source(kind)) => Some(kind),
                            _ => None,
                        },
                        group: matches!(call, Some(BlockCall::Group)),
                        line: statement_line,
                        opener: line_start,
                    });
                }
            }
        }
        // A line ending mid-expression; one that only leaves a bracket open
        // starts a fresh expression on the next line.
        let unfinished = literal.is_some()
            || masked.ends_with(['\\', ',', '(', '[', '+', '-', '*', '='])
            || masked.ends_with("||")
            || masked.ends_with("&&");
        carried = if unfinished {
            let tail = masked.rsplit(';').next().unwrap_or_default();
            tail.trim_end_matches('\\').trim().to_string()
        } else {
            String::new()
        };
    }
    open
}

/// The pending DSL call (see [`block_stack`]) when it sits at brace
/// level `level`, in which case the block opening there is its block.
fn take_call(pending: &mut Option<(usize, BlockCall)>, level: usize) -> Option<BlockCall> {
    pending.take_if(|(l, _)| *l == level).map(|(_, call)| call)
}

/// Whether `rest`, what follows the word `source` that starts an
/// expression, makes it a call with arguments, and whether those are in
/// parentheses (`source(…)`). `source = …` assigns a local variable.
pub(crate) fn source_call_args(rest: &str) -> Option<bool> {
    if rest.starts_with('(') {
        return Some(true);
    }
    let args = rest.strip_prefix([' ', '\t'])?.trim_start();
    (!args.is_empty() && !args.starts_with('=')).then_some(false)
}

/// [`ruby_words`] and the brackets (`(`, `)`, `[`, `]`, `{`, `}`) of a
/// masked code line, in order, with their byte range.
fn ruby_tokens(code: &str) -> impl Iterator<Item = (&str, usize, usize)> {
    let mut words = ruby_words(code).peekable();
    let mut brackets = code
        .match_indices(['(', ')', '[', ']', '{', '}'])
        .map(|(at, b)| (b, at, at + 1))
        .peekable();
    std::iter::from_fn(move || match (words.peek(), brackets.peek()) {
        (Some(w), Some(b)) if b.1 < w.1 => brackets.next(),
        (Some(_), _) => words.next(),
        (None, _) => brackets.next(),
    })
}

/// The keyword-like words of a masked code line, with their byte range: a
/// symbol (`:if`), method call (`.class`) or variable sigil is a name, and
/// so are a predicate or bang (`begin?`) and a hash label (`if:`).
pub(crate) fn ruby_words(code: &str) -> impl Iterator<Item = (&str, usize, usize)> {
    let bytes = code.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            if !is_ident_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let prev_ok = start == 0 || !matches!(bytes[start - 1], b':' | b'.' | b'@' | b'$');
            let next_ok = match bytes.get(i) {
                Some(b'?' | b'!') => false,
                Some(b':') => bytes.get(i + 1) == Some(&b':'),
                _ => true,
            };
            if prev_ok && next_ok {
                return Some((&code[start..i], start, i));
            }
        }
        None
    })
}

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii()
}

/// Whether a keyword or literal after `before` (the masked code before it
/// in its statement) starts an expression, as opposed to modifying the
/// statement before it (`gem "x" if cond`, `x.save! if y`) or dividing.
pub(crate) fn starts_expression(before: &str) -> bool {
    let before = before.trim_end();
    let Some(last) = before.bytes().next_back() else {
        return true;
    };
    match last {
        b'=' | b'(' | b'[' | b'{' | b',' | b';' | b'|' | b'&' | b'>' | b'<' | b'+' | b'-'
        | b'*' | b'~' => true,
        // A unary `!`, not a bang method (`x.save! if y`).
        b'!' => before.len() == 1 || !is_ident_byte(before.as_bytes()[before.len() - 2]),
        // A label (`require: if …`) or a ternary's `:`, not `Foo::`.
        b':' => !before.ends_with("::"),
        // A ternary's `?`, not a predicate (`x.empty? if y`).
        b'?' => before[..before.len() - 1].ends_with(char::is_whitespace),
        b if is_ident_byte(b) => {
            let word_start = before
                .bytes()
                .rposition(|b| !is_ident_byte(b))
                .map_or(0, |i| i + 1);
            let called = word_start > 0
                && matches!(before.as_bytes()[word_start - 1], b'.' | b':' | b'@' | b'$');
            !called
                && matches!(
                    &before[word_start..],
                    "then"
                        | "else"
                        | "elsif"
                        | "do"
                        | "begin"
                        | "ensure"
                        | "and"
                        | "or"
                        | "not"
                        | "when"
                        | "in"
                        | "if"
                        | "unless"
                        | "while"
                        | "until"
                        | "case"
                )
        }
        _ => false,
    }
}

/// Whether `rest` (what follows `def`) is an endless method (`def x = 1`,
/// `def x(a = f()) = a`, `def ==(o) = …`), which Ruby closes without an
/// `end`. A setter (`def x=(v)`) is not.
fn endless_def(rest: &str) -> bool {
    let rest = rest.trim_start();
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let name_len = if rest.starts_with(ident) {
        // `x`, `self.x`, `x?`, `x!`.
        let len = rest
            .find(|c: char| !(ident(c) || c == '.'))
            .unwrap_or(rest.len());
        len + usize::from(rest[len..].starts_with(['?', '!']))
    } else {
        // An operator method: `==`, `<=>`, `[]=`, `+@`, ….
        rest.find(|c: char| !"[]=!<>+-*/%~^&|@".contains(c))
            .unwrap_or(rest.len())
    };
    if name_len == 0 {
        return false;
    }
    let mut tail = &rest[name_len..];
    if tail.starts_with('(') {
        let mut depth = 0usize;
        let Some(close) = tail.find(|c: char| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            depth == 0
        }) else {
            return false;
        };
        tail = &tail[close + 1..];
    } else if !tail.starts_with([' ', '\t']) {
        return false;
    }
    tail.trim_start()
        .strip_prefix('=')
        .is_some_and(|t| !t.starts_with(['=', '~', '>']))
}

/// The local variables the code read so far has assigned (`n = 7`,
/// `n += 1`) or taken as block parameters (`{ |n| … }`, `do |n|`).
///
/// Ruby reads `name %(…)` and `name <<ID` by what `name` is: after a local
/// variable the `%` is a modulo and the `<<` an append, and after anything
/// else (a command call: `puts %(Don't …)`, `warn <<MSG`) they open a
/// literal that is the call's argument (#2614).
///
/// The set is one for the file, with no scopes, and a variable that gets
/// its value any other way (a method parameter, all but the last target of
/// `a, b = …`, `for`, `rescue => e`) is not in it and reads as a call. So
/// neither reader trusts the literal further than the text bears out: a
/// `%`-literal after a command call must close on its line, and a heredoc
/// after one must have its terminator below.
#[derive(Default)]
pub(crate) struct Locals(std::collections::HashSet<String>);

impl Locals {
    /// The identifier at the end of `code`, when it can name a local
    /// variable: a lowercase word that is not a method called on a
    /// receiver, a symbol or an instance or global variable.
    fn candidate(code: &str) -> Option<&str> {
        let start = code
            .bytes()
            .rposition(|b| !is_ident_byte(b))
            .map_or(0, |i| i + 1);
        let word = &code[start..];
        let first = *word.as_bytes().first()?;
        let sigil = start > 0 && matches!(code.as_bytes()[start - 1], b'.' | b':' | b'@' | b'$');
        (!sigil && (first.is_ascii_lowercase() || first == b'_' || !first.is_ascii()))
            .then_some(word)
    }

    /// Records the target of the assignment whose `=` follows `before`
    /// (`n `, `n +`, `n ||`).
    fn assigned(&mut self, before: &str) {
        let target = before
            .trim_end()
            .trim_end_matches(['|', '&', '+', '-', '*', '/', '%', '^'])
            .trim_end();
        if let Some(name) = Self::candidate(target) {
            self.0.insert(name.to_string());
        }
    }

    /// Records the names between the `|` of a block's parameter list
    /// (`params` is masked code): of each parameter, the name before its
    /// default (`a`, `*rest`, `b = "x"`, `key: 1`, `(c, d)`).
    fn block_parameters(&mut self, params: &str) {
        for param in params.split(',') {
            let name = param.split(['=', ':']).next().unwrap_or_default();
            if let Some(name) = Self::candidate(name.trim_end().trim_end_matches(')')) {
                self.0.insert(name.to_string());
            }
        }
    }

    /// Whether a `%` or `<<` after `before`, followed by the byte `next`,
    /// opens a literal as the first argument of a command call: Ruby's
    /// rule for the code after a name that is not a local variable is a
    /// space before the operator and none after it (`puts %(a)`, `warn
    /// <<MSG`; `puts % a` and `puts << a` are operators, and so is `%=`).
    fn command_argument(&self, before: &str, next: Option<u8>) -> bool {
        let spaced = before.ends_with([' ', '\t']);
        let glued = next.is_some_and(|b| !b.is_ascii_whitespace() && b != b'=');
        let before = before.trim_end();
        let start = before
            .bytes()
            .rposition(|b| !is_ident_byte(b))
            .map_or(0, |i| i + 1);
        let word = &before[start..];
        let prev = start.checked_sub(1).map(|i| before.as_bytes()[i]);
        // A number, a variable with a sigil, a symbol and a word that is a
        // value end an expression: an operator follows. `class <<self`
        // opens a singleton class.
        const VALUES: [&str; 9] = [
            "end",
            "nil",
            "true",
            "false",
            "self",
            "class",
            "__FILE__",
            "__LINE__",
            "__ENCODING__",
        ];
        let value = word.is_empty()
            || word.as_bytes()[0].is_ascii_digit()
            || (matches!(prev, Some(b'@' | b'$' | b':')) && !before[..start].ends_with("::"))
            || VALUES.contains(&word);
        // A name after `.` or `::` is a method called on a receiver, never
        // the variable of that name.
        let called = prev == Some(b'.') || before[..start].ends_with("::");
        let local = !called && self.0.contains(word);
        spaced && glued && !value && !local
    }
}

/// A string or `%`-literal left open at the end of a line.
#[derive(Clone, Copy)]
struct Literal {
    open: u8,
    close: u8,
    /// Nesting of `open` inside a bracketed literal (`%w[a [b] c]`).
    depth: usize,
}

/// `line` up to its `#` comment, with the contents of every string,
/// character literal, backtick, `%`-literal (`%w[…]`, `%i(…)`, `%q{…}`, …) and regexp literal
/// masked as `x`, byte for byte, so a keyword or `#` inside one never counts
/// as code. The delimiters stay. A string or `%`-literal still open at the
/// end of the line is carried in `literal` to mask the next line from its
/// start. A `%`-literal also opens after a command call (`puts %(…)`),
/// which `locals` tells from a modulo, when it closes on the line; the
/// line's own assignments and block parameters are recorded there.
fn masked_ruby_code(line: &str, literal: &mut Option<Literal>, locals: &mut Locals) -> String {
    let bytes = line.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    if let Some(lit) = literal.take() {
        match mask_literal(bytes, &mut out, 0, lit) {
            Ok(end) => i = end + 1,
            Err(lit) => {
                *literal = Some(lit);
                i = bytes.len();
            }
        }
    }
    // Where the block parameter list that is open starts (`{ |a, b|`).
    let mut params: Option<usize> = None;
    while i < bytes.len() {
        let b = bytes[i];
        let before = std::str::from_utf8(&out[..i]).unwrap_or_default();
        // A `%`-literal read as the argument of a command call.
        let mut argument = false;
        let (lit, body) = match b {
            b'#' => {
                out.truncate(i);
                break;
            }
            // A character literal (`?(`, `?}`, `?\n`): its character is
            // not code.
            b'?' if starts_expression(before) => {
                let len = match bytes.get(i + 1) {
                    Some(b'\\') => 2,
                    Some(c) if c.is_ascii_punctuation() => 1,
                    _ => 0,
                };
                let next = bytes.get(i + 1 + len).copied();
                if len > 0 && !next.is_some_and(is_ident_byte) {
                    out[i + 1..(i + 1 + len).min(bytes.len())].fill(b'x');
                }
                i += 1 + len;
                continue;
            }
            b'"' | b'\'' | b'`' => (
                Literal {
                    open: b,
                    close: b,
                    depth: 0,
                },
                i + 1,
            ),
            b'/' if starts_expression(before) => (
                Literal {
                    open: b,
                    close: b,
                    depth: 0,
                },
                i + 1,
            ),
            b'=' => {
                let compares = matches!(bytes.get(i + 1), Some(b'=' | b'~' | b'>'))
                    || before.ends_with(['=', '!', '<', '>']);
                if !compares {
                    locals.assigned(before);
                }
                i += 1;
                continue;
            }
            // A block's parameter list: `{ |a, b|` or `do |a, b|`. What
            // stands between the two `|` is read as any other code, so a
            // literal in a default is masked.
            b'|' => {
                if let Some(start) = params.take() {
                    locals.block_parameters(&before[start..]);
                } else if before.trim_end().ends_with('{')
                    || ruby_words(before).last().is_some_and(|(word, _, end)| {
                        word == "do" && before[end..].trim().is_empty()
                    })
                {
                    params = Some(i + 1);
                }
                i += 1;
                continue;
            }
            b'%' if starts_expression(before)
                || locals.command_argument(before, bytes.get(i + 1).copied()) =>
            {
                argument = !starts_expression(before);
                let mut j = i + 1;
                if bytes.get(j).is_some_and(|c| b"wWiIqQrsx".contains(c)) {
                    j += 1;
                }
                match bytes.get(j) {
                    Some(&open) if open.is_ascii_punctuation() => {
                        let close = match open {
                            b'(' => b')',
                            b'[' => b']',
                            b'{' => b'}',
                            b'<' => b'>',
                            _ => open,
                        };
                        (
                            Literal {
                                open,
                                close,
                                depth: 0,
                            },
                            j + 1,
                        )
                    }
                    _ => {
                        i += 1;
                        continue;
                    }
                }
            }
            _ => {
                i += 1;
                continue;
            }
        };
        match mask_literal(bytes, &mut out, body, lit) {
            Ok(end) => i = end + 1,
            // An unclosed `/` was a division after all, and an unclosed
            // `%` after a name was a modulo after a variable `locals`
            // does not know.
            Err(_) if b == b'/' || argument => {
                out[body..].copy_from_slice(&bytes[body..]);
                i += 1;
            }
            Err(lit) => {
                *literal = Some(lit);
                break;
            }
        }
    }
    // The delimiters are ASCII, so a masked run never cuts a multi-byte
    // character: the result is still UTF-8.
    String::from_utf8(out).unwrap_or_default()
}

/// Masks `lit`'s body in `out` from byte `from` of `bytes`: `Ok` with the
/// closing delimiter's index, or `Err` with the literal still open at the
/// end of the line.
fn mask_literal(
    bytes: &[u8],
    out: &mut [u8],
    from: usize,
    mut lit: Literal,
) -> Result<usize, Literal> {
    let mut j = from;
    while j < bytes.len() {
        let c = bytes[j];
        if c == b'\\' {
            out[j] = b'x';
            if let Some(next) = out.get_mut(j + 1) {
                *next = b'x';
            }
            j += 2;
            continue;
        }
        if c == lit.close && lit.depth == 0 {
            return Ok(j);
        }
        if lit.open != lit.close && c == lit.open {
            lit.depth += 1;
        } else if lit.open != lit.close && c == lit.close {
            lit.depth -= 1;
        }
        out[j] = b'x';
        j += 1;
    }
    Err(lit)
}

/// The heredocs a line opens (`<<~EOS`, `<<-"EOS"`, `x = <<EOS`), in
/// order, as (terminator, may be indented). `masked` is `line` through
/// [`masked_ruby_code`], so an opener inside a literal or comment does not
/// count, and neither does an append (`list << x`, `a<<B`, `class <<self`):
/// a bare `<<NAME` must start an expression or be the argument of a command
/// call (`warn <<MSG`), which `locals` tells from an append to a variable
/// (`list <<item`). `below` is the source after the line: a heredoc after
/// a command call counts only when its terminator stands there, since
/// `locals` does not know every variable.
fn heredoc_openers(line: &str, masked: &str, locals: &Locals, below: &str) -> Vec<(String, bool)> {
    let bytes = masked.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = masked[i..].find("<<").map(|p| p + i) {
        i = at + 2;
        if at > 0 && (is_ident_byte(bytes[at - 1]) || matches!(bytes[at - 1], b')' | b']' | b'}')) {
            continue;
        }
        let mut j = at + 2;
        let indented = matches!(bytes.get(j), Some(b'~' | b'-'));
        if indented {
            j += 1;
        }
        let id = match bytes.get(j) {
            Some(&q @ (b'"' | b'\'' | b'`')) => masked[j + 1..]
                .find(q as char)
                .map(|end| &line[j + 1..j + 1 + end]),
            Some(&b) if b.is_ascii_alphabetic() || b == b'_' => {
                let len = masked[j..]
                    .bytes()
                    .position(|b| !is_ident_byte(b))
                    .unwrap_or(masked.len() - j);
                let id = &line[j..j + len];
                let opens = indented
                    || starts_expression(&masked[..at])
                    || (locals.command_argument(&masked[..at], Some(b))
                        && below.lines().any(|body| body == id));
                opens.then_some(id)
            }
            _ => None,
        };
        if let Some(id) = id.filter(|id| !id.is_empty()) {
            out.push((id.to_string(), indented));
            i = j + 1;
        }
    }
    out
}

/// `text` with everything that is not code blanked, byte for byte: the
/// contents of strings and other literals are `x` ([`masked_ruby_code`]),
/// and comments, `=begin` … `=end` blocks, heredoc bodies, the `__END__`
/// data section and a leading BOM are spaces. Line breaks stay, so a byte
/// offset or a line of the result is the same offset or line of `text`.
pub(crate) fn masked_source(text: &str) -> String {
    masked_source_with_tail(text).0
}

/// Also report whether a line appended at EOF would be inside a literal,
/// a block comment, a heredoc or the data section instead of Ruby code.
pub(super) fn masked_source_with_tail(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut block_comment = false;
    let mut data_section = false;
    let mut heredocs: std::collections::VecDeque<(String, bool)> = Default::default();
    let mut literal: Option<Literal> = None;
    let mut locals = Locals::default();
    // Where the source below the line starts.
    let mut below = 0;
    for (n, raw) in text.split_inclusive('\n').enumerate() {
        below += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let ending = &raw[line.len()..];
        let blank = |out: &mut String| {
            out.extend(std::iter::repeat_n(' ', line.len()));
            out.push_str(ending);
        };
        let marker = |word: &str| {
            line.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        };
        if data_section {
            blank(&mut out);
            continue;
        }
        if block_comment {
            block_comment = !marker("=end");
            blank(&mut out);
            continue;
        }
        if let Some((id, indented)) = heredocs.front() {
            let body = if *indented { line.trim_start() } else { line };
            if body == id {
                heredocs.pop_front();
            }
            blank(&mut out);
            continue;
        }
        if literal.is_none() && marker("=begin") {
            block_comment = true;
            blank(&mut out);
            continue;
        }
        if literal.is_none() && line.trim_end() == "__END__" {
            data_section = true;
            blank(&mut out);
            continue;
        }
        let bom = if n == 0 {
            crate::formats::text::split_bom(line).0.len()
        } else {
            0
        };
        let masked = masked_ruby_code(&line[bom..], &mut literal, &mut locals);
        heredocs.extend(heredoc_openers(
            &line[bom..],
            &masked,
            &locals,
            &text[below..],
        ));
        out.extend(std::iter::repeat_n(' ', bom));
        out.push_str(&masked);
        out.extend(std::iter::repeat_n(' ', line.len() - bom - masked.len()));
        out.push_str(ending);
    }
    let non_code_tail = data_section || block_comment || literal.is_some() || !heredocs.is_empty();
    (out, non_code_tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mask keeps every byte offset: literals are `x`, what is not code
    /// is blank, and line breaks (CRLF included) stay.
    #[test]
    fn masked_source_keeps_offsets_and_blanks_what_is_not_code() {
        let text = "\u{feff}gem \"rack\", '~> 2' # why\r\n=begin\ngem \"x\"\n=end\nx = <<~EOS\n  gem \"y\"\nEOS\ngem \"z\",\n  require: %w[a b]\n__END__\ngem \"w\"\n";
        let masked = masked_source(text);
        assert_eq!(masked.len(), text.len());
        assert_eq!(
            masked,
            "   gem \"xxxx\", 'xxxx'      \r\n      \n       \n    \nx = <<~EOS\n         \n   \ngem \"x\",\n  require: %w[xxx]\n       \n       \n"
        );
    }

    /// #2614: a `%`-literal or a heredoc that is the argument of a command
    /// call is not code, so an apostrophe in it opens no string and the
    /// lines below it stay code.
    #[test]
    fn a_literal_after_a_command_call_is_masked() {
        for (text, want) in [
            (
                "puts %(Don't run)\ngem \"rack\"\n",
                "puts %(xxxxxxxxx)\ngem \"xxxx\"\n",
            ),
            (
                "abort %q{Don't} if ENV[\"NOPE\"]\ngem \"rack\"\n",
                "abort %q{xxxxx} if ENV[\"xxxx\"]\ngem \"xxxx\"\n",
            ),
            (
                "Kernel.warn %w[don't run]\ngem \"rack\"\n",
                "Kernel.warn %w[xxxxxxxxx]\ngem \"xxxx\"\n",
            ),
            (
                "warn <<MSG\nDon't run\nMSG\ngem \"rack\"\n",
                "warn <<MSG\n         \n   \ngem \"xxxx\"\n",
            ),
            // A method called on a receiver is no variable, though one has
            // its name.
            (
                "warn = 1\nKernel::warn %(Don't run)\nKernel.warn %(Don't run)\ngem \"rack\"\n",
                "warn = 1\nKernel::warn %(xxxxxxxxx)\nKernel.warn %(xxxxxxxxx)\ngem \"xxxx\"\n",
            ),
            (
                "raise <<MSG if root?\nDon't run\nMSG\ngem \"rack\"\n",
                "raise <<MSG if root?\n         \n   \ngem \"xxxx\"\n",
            ),
        ] {
            assert_eq!(masked_source(text), want, "{text:?}");
        }
    }

    /// The other reading of the same bytes: a modulo or an append after a
    /// local variable, a number or a value, and an operator with a space
    /// after it or none before it. What follows stays code.
    #[test]
    fn an_operator_after_a_value_is_not_a_literal() {
        for text in [
            "n = 7\nm = n %(3) + 1\ngem 'rack'\n",
            "n ||= 7\nputs n %(3)\ngem 'rack'\n",
            "[7].each { |n, m| puts n %(3) + m %(2) }\ngem 'rack'\n",
            "[7].each do |n|\n  puts n %(3)\nend\ngem 'rack'\n",
            "m = 7 %(3)\ngem 'rack'\n",
            "m = @n %(3) + $n %(2)\ngem 'rack'\n",
            "puts n % (3)\ngem 'rack'\n",
            "puts n%(3)\ngem 'rack'\n",
            "n %= 3\ngem 'rack'\n",
            "list = []\nlist <<item\ngem 'rack'\n",
            "list = []\nlist << item\ngem 'rack'\n",
            "puts << item\ngem 'rack'\n",
            "class <<self\nend\ngem 'rack'\n",
            "puts __FILE__ %[a]\ngem 'rack'\n",
            // Variables the reader does not know (all but the last target
            // of a multiple assignment): a heredoc with no terminator
            // below and a `%`-literal that does not close on its line are
            // operators.
            "a, b = [], []\na <<item\ngem 'rack'\n",
            "major, minor = 3, 1\nputs major %-2 == 0\ngem 'rack'\n",
        ] {
            let masked = masked_source(text);
            assert_eq!(
                masked,
                text.replace("'rack'", "'xxxx'"),
                "{text:?}: every byte is code"
            );
        }
    }

    /// A block's parameter list is code like any other: a string in a
    /// default is masked, so a keyword or a `|` in it is not code, and the
    /// string is not a parameter.
    #[test]
    fn a_literal_in_a_block_parameter_default_is_masked() {
        for (text, want) in [
            (
                "names.each { |n, kind = \"end\"| gem n }\ngem 'rack'\n",
                "names.each { |n, kind = \"xxx\"| gem n }\ngem 'xxxx'\n",
            ),
            (
                "names.each { |a, b = 'it|s'| gem a }\ngem 'rack'\n",
                "names.each { |a, b = 'xxxx'| gem a }\ngem 'xxxx'\n",
            ),
            // The parameters are variables, the masked default is not.
            (
                "names.each do |n, kind = \"x\"|\n  puts n %(3), kind %(2)\n  puts x %(Don't)\nend\n",
                "names.each do |n, kind = \"x\"|\n  puts n %(3), kind %(2)\n  puts x %(xxxxx)\nend\n",
            ),
        ] {
            assert_eq!(masked_source(text), want, "{text:?}");
        }
        // The `end` in the default closes nothing: the `source` block is
        // still open at the declaration below it.
        let text = "source 'https://a' do\n  %w[x].each { |n, kind = \"end\"| gem n }\n  gem 'rack'\nend\n";
        let at = text.find("  gem 'rack'").unwrap();
        assert!(
            block_stack(text, at)
                .iter()
                .any(|frame| frame.source == Some(BlockSource::Source)),
            "the source block is open"
        );
    }

    /// A block's source call is recorded with the frame it opens.
    #[test]
    fn block_stack_names_the_source_call_of_a_block() {
        let at = |text: &str| {
            block_stack(text, text.find("gem \"x\"").unwrap())
                .iter()
                .map(|f| f.source)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            at("source \"https://a.example\" do\n  group :test do\n    gem \"x\"\n"),
            [Some(BlockSource::Source), None]
        );
        assert_eq!(
            at("git \"https://a.example/x.git\" do\n  gem \"x\"\n"),
            [Some(BlockSource::Git)]
        );
        assert_eq!(
            at("github \"a/x\" do\n  gem \"x\"\n"),
            [Some(BlockSource::Github)]
        );
        assert_eq!(
            at("path \"components\" do\n  gem \"x\"\n"),
            [Some(BlockSource::Path)]
        );
        // A local variable of that name opens nothing.
        assert_eq!(at("path = \"x\"\ngroup :a do\n  gem \"x\"\n"), [None]);
        assert!(at("source \"https://a.example\"\ngem \"x\"\n").is_empty());
    }
}
