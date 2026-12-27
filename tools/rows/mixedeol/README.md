# A file that mixes CRLF and LF, through a write and its undo (#814)

- `scratch_gem_round_trip.patch` (`git apply` onto 585a105, never
  committed): one test in `patch/redirect/upstream/gem.rs` that pins a
  transitive and a direct gem in seven Gemfiles of mixed endings (LF in
  the majority, CRLF in the majority, a tie, no final break, CRLF on the
  last line only, CRLF on the pinned line only) and undoes the pin.
  `cargo test -p socket-patch-core --lib scratch_mixed_eol_round_trip --
  --nocapture` prints each file as written and as restored.
- npm, vendored: a `package.json` with one CRLF line among LF ones, and
  one LF line among CRLF ones, `npm install`, `scan --mode vendored`
  against `../hapi.py`, `vendor --revert`, `cmp` with the saved files.

Entry 12-27 09Z, 585a105: all seven Gemfiles and both npm projects come
back byte for byte. The added Gemfile line takes the ending of the
majority (LF on a tie), the option added to an existing line keeps that
line's ending. A vendored npm scan does not write `package.json`: the two
`npm_dir.rs` sites rewrite the manifest of the vendored package, for vlt.
