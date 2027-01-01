# Which source file did an "Areas examined" section last name

`python3 lastseen.py <repository>` from the ledger's root: every `.rs`
file under `crates/*/src`, with the newest entry whose "Areas examined"
section names it (by base name; `mod.rs`, `tests.rs`, `lib.rs` and
`main.rs` by their last two path parts), how many entries do, and its
line count; the 70 least recently named first. `00000000` is "never".

A file can be run or read under another name (its module, a suite, a
tool), so a "never" row is a place to look, not a finding: grep the
entries for the plain words first.

01-01 07Z on 585a105: 42 files are never named, 30 of them test files
in core. Of those, `golden.rs` and the sweeps that use it
(`*_equivalence_tests.rs`, `tests/equivalence/*.golden`) were read that
run; the rest were not.
