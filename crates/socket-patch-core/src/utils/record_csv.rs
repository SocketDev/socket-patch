//! Rows of a Python `RECORD` file (PEP 376, PEP 627): one CSV row per
//! installed file, `path,<algorithm>=<urlsafe base64 digest>,<size>`, with
//! `"`-quoted fields doubling `"`. Read by the hosted stale-install probe
//! (the patched wheel's own `RECORD`) and by the sidecar that rewrites an
//! installed copy's rows after a patch, so both split a row the same way.

use std::borrow::Cow;
use std::ops::Range;

/// One field of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Field {
    /// The field's value: quotes removed, doubled quotes halved.
    pub value: String,
    /// The bytes of the row the field spans, quotes included, separators
    /// not.
    pub span: Range<usize>,
}

/// One row, split into fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub fields: Vec<Field>,
    /// Whether a quoted field was still open at the end of the line: its
    /// value holds a line break, so the row goes on in the next line and
    /// this split is not the row.
    pub unterminated: bool,
}

/// Split one line of a `RECORD` (without its line terminator) into fields.
pub(crate) fn parse_row(line: &str) -> Row {
    let mut fields = Vec::new();
    let mut value = String::new();
    let mut start = 0;
    let mut quoted = false;
    let mut chars = line.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' if quoted && chars.peek().is_some_and(|(_, next)| *next == '"') => {
                value.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(Field {
                    value: std::mem::take(&mut value),
                    span: start..at,
                });
                start = at + 1;
            }
            _ => value.push(c),
        }
    }
    fields.push(Field {
        value,
        span: start..line.len(),
    });
    Row {
        fields,
        unterminated: quoted,
    }
}

/// `value` as a field of a row: quoted when it holds a separator, a quote
/// or a line break, as Python's `csv` module writes it.
pub(crate) fn quote_field(value: &str) -> Cow<'_, str> {
    if value.contains([',', '"', '\r', '\n']) {
        Cow::Owned(format!("\"{}\"", value.replace('"', "\"\"")))
    } else {
        Cow::Borrowed(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(line: &str) -> Vec<String> {
        parse_row(line)
            .fields
            .into_iter()
            .map(|f| f.value)
            .collect()
    }

    #[test]
    fn splits_plain_and_quoted_fields() {
        assert_eq!(
            values("pkg/mod.py,sha256=abc,12"),
            ["pkg/mod.py", "sha256=abc", "12"]
        );
        assert_eq!(
            values("\"pkg/a,b.py\",sha256=abc,1"),
            ["pkg/a,b.py", "sha256=abc", "1"]
        );
        assert_eq!(values("\"say \"\"hi\"\".py\",,"), ["say \"hi\".py", "", ""]);
        assert_eq!(values(""), [""]);
    }

    /// A span is the field as written, quotes included: what an edit of one
    /// field replaces, leaving every other byte of the row alone.
    #[test]
    fn spans_cover_the_field_as_written() {
        let line = "\"pkg/a,b.py\",sha256=abc,12";
        let row = parse_row(line);
        assert!(!row.unterminated);
        let written: Vec<&str> = row.fields.iter().map(|f| &line[f.span.clone()]).collect();
        assert_eq!(written, ["\"pkg/a,b.py\"", "sha256=abc", "12"]);

        let line = "ünï/mod.py,,";
        let row = parse_row(line);
        assert_eq!(&line[row.fields[0].span.clone()], "ünï/mod.py");
        assert_eq!(row.fields[2].span, line.len()..line.len());
    }

    #[test]
    fn an_open_quote_is_reported() {
        assert!(parse_row("\"pkg/a").unterminated);
        assert!(!parse_row("\"pkg/a\"").unterminated);
    }

    #[test]
    fn quoting_round_trips() {
        for path in ["pkg/mod.py", "pkg/a,b.py", "say \"hi\".py"] {
            let line = format!("{},sha256=abc,1", quote_field(path));
            assert_eq!(values(&line)[0], path, "{line}");
        }
        assert_eq!(quote_field("pkg/mod.py"), "pkg/mod.py");
    }
}
