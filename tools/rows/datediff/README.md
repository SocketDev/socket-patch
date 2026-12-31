# datediff: the hand-written date parser and formatter against Python

`api/date.rs` (`parse_timestamp_secs`, which orders patches by `publishedAt`) and
`vex/time.rs` (`unix_to_ymdhms`, the clock of a VEX document and of telemetry) were read by
three entries and never run against a reference. A scratch crate takes both files by
`#[path]` (set `<repo>` in `main.rs`; it goes in `src/`), reads cases on stdin and prints
the answer; `gen.py <cases> <expected>` writes the cases and Python's answers.

    python3 gen.py in.txt exp.txt && cargo build --release && ./target/release/datediff < in.txt > got.txt
    paste exp.txt got.txt | awk -F'\t' '$1 != $2' | head

The cases: every day from 1970 to 2500 at its first and last second, 200,000 random seconds
to 2100 and 20,000 to 9999. Each second is formatted by `unix_to_ymdhms` and parsed back
from the HTTP date the patch service sends; every seventh also without the weekday, with a
one-digit day, as RFC 3339 (`Z`, a fraction, `+00:00` after a space, lower case), as
`email.utils` writes it, and with one of eleven offsets in both offset spellings.

12-31 03Z on 585a105: 2,081,723 cases, no difference. Not run: a two-digit year, a named
zone other than GMT, a leap second, dates before 1970 (the parser refuses them).
