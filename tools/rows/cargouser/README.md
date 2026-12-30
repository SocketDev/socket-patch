# A hosted Cargo undo where the user's cargo config replaces crates.io (L1592; entry 12-30 05Z)

The 12-30 03Z entry read that the lock keeps crates.io's source string
and checksum under source replacement and left it "not run".

`rows.sh <cli> <work> <tools/rows> [row ...]`, where `<work>` holds

- `seed/`: a project locked by real cargo on `serde` 1.0.190
  (`cargo update --precise 1.0.190 serde`; six packages, lock v4);
- `vendor/`: `cargo vendor` of it;
- `mirror/`: a sparse index, the six crates' files from
  `index.crates.io` and a `config.json` whose `dl` is
  `https://static.crates.io/crates`.

It starts `../cargoabove/viewapi.py` and `python3 -m http.server` over
`mirror/`. The pin is written by hand in the shape of the rewriter's
golden (`tests/fixtures/redirect/cargo/cargo/basic/expected`): the view
API serves no grant, so no scan can write it.

Rows, by what `$CARGO_HOME/config.toml` holds: `none`, `user-mirror` (a
`[source.corp] registry = "sparse+http://127.0.0.1:<port>/"`),
`user-dir` (a directory source; cargo runs `--offline`),
`user-mirror-closed` (the undo behind a dead proxy). Each prints
`cargo metadata --locked` before the pin, the undo's exit and codes, the
lock and manifest against what cargo wrote, what is left of
`.cargo/config.toml`, and `cargo metadata --locked` again.
`UNDO="remove pkg:cargo/serde@1.0.190"` runs `remove`.

On 585a105, cargo 1.93.1: `rollback` and `remove` exit 0 in the first
three rows, the lock and the manifest come back byte for byte, the
registry block is gone and cargo reads the lock under the row's config.
Behind the dead proxy the undo exits 1 (`hosted_restore_refused`, the
request to `index.crates.io` named) and changes nothing. In that row
`cargo --locked after: 101` is the pin kept and the patch host out of
this sandbox's reach, not a finding.

The refusal's remedy names `Cargo.lock` alone (the pin is three files):
that is #2765.
