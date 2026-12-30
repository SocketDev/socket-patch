# ledgersnap: the vendor ledger's version-2 encoding under a fuzz

`vendor/ledger_snapshots.rs` writes the `new` text of a whole-file wiring
record (a NuGet config, a `pylock*.toml`, a PEP 723 script, a Hatch
document) as copy and insert operations over the record's `original`.
`encode` does not check that the operations rebuild the text; `decode`
checks the hash and calls the ledger unreadable on a mismatch. So a wrong
diff would brick every vendor command of the project.

`snapshot_fuzz.rs` is appended to that file (never committed), then
`cargo test -p socket-patch-core --lib --no-run` and
`<binary> scratch_ --nocapture`:

- every pair of line sequences over two lines of up to six lines, with and
  without a final newline (253 texts, 64,009 pairs), through `line_diff`;
- 60,000 pairs (`SCRATCH_CASES`) of a text and an edit of it (inserts,
  deletes, replacements, duplicated, moved and swapped blocks; empty
  lines, CRLF, multi-byte characters, a BOM, long lines; unrelated texts
  one time in twelve), each through `line_diff` and through `encode`, the
  JSON bytes and `decode` for two record kinds;
- the diff bound: edit distances of 1,020 to 2,048 lines.

On 585a105 (12-30 15Z): clean. 31,586 of the 60,000 pairs were stored as
an edit and every one came back as the version-1 ledger.
