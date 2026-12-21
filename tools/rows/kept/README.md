# A kept vendored artifact wired again; a lost ledger entry under the scans; a merge of two vendoring branches

Scratch tests over the ten ecosystem fixtures
(`crates/socket-patch-cli/tests/vendor_ecosystem_fixtures`), run through
the built binary. Never commit them to `main`.

`fixtures.rs`: copy to `crates/socket-patch-cli/tests/zz_scratch_kept.rs`,
then `cargo test -p socket-patch-cli --test zz_scratch_kept <test> -- --nocapture`
(`ECO=<fixture>[,<fixture>]` narrows most of them).

The fixtures' runner takes a literal `--offline` out of a `vendor` call and
sets `SOCKET_VENDOR_URL` last. So an offline row passes
`SOCKET_OFFLINE=true`, and a row with the patch service down passes
`--vendor-url http://127.0.0.1:9` (or uses `run_outage`). A `scan` row
needs a patch API: `python3 tools/rows/emptyapi.py <port> <log>` offers no
patch, and `ROW_API=http://127.0.0.1:<port>` hands it to the rows.

- `entry_dropped_steps`: one ledger entry dropped (`DROP=entry|ledger|dir|none`),
  then each of `STEPS` (`;` between rows, `&&` between commands, `M:` keeps
  the offline manifest, `{ALPHA}` is the purl). Prints whether a project
  file still names an artifact that is gone (`DANGLING`).
- `merged_branches`: a real `git merge` of a branch that vendored `alpha`
  and one that vendored `beta`. The ledger conflict is resolved by joining
  both sides' `entries`. `RESOLVE=ideal` resolves the other conflicts to
  what one run vendoring both writes; without it `git merge-file --union`
  does, which breaks the fixtures' one-line files (`SHOWDIFF=1` prints
  how). `ROWS` are checked against the base commit (`P:`), a branch (`A:`,
  `B:`) or the merged tree.
- `offline_vendor_each_backend`: `vendor` offline on a fresh project, an
  in-sync one, one whose project files went back, one with an artifact
  deleted (also `repair`).
- `preserve_state_then_vendor` (a table; `UNDO=` picks another undo,
  `DETAIL=1`, `SHOWFILE=<rel>,<rel>`), `preserve_state_then_vendor_during_an_outage`,
  `relock_then_offline_vendor` (only the lock file put back).
- `undo_steps_vs_pristine`: `STEPS` on a vendored fixture, then the tree
  against the one before vendoring.
- `transcript`: the human output of the flow for one `ECO`.

12-21 03Z on 585a105:
- A kept artifact is wired again with no network by npm, pnpm, PyPI and
  Maven. Cargo, Go, gem, Composer and NuGet ask the patch service first:
  exit 1 offline and with the service down (#3023).
- A dropped entry under `scan --prune`, `--mode vendored --prune`,
  `--sync`, `--mode hosted`: nothing written in 40 rows; nine fixtures
  warn `vendor_orphan_still_wired`, Maven says nothing (#3021's comment).
- Two vendoring branches merged: every check and undo is right in all ten
  (50 rows) once the conflicts are resolved to valid files.
- The offline gate: a fresh project refuses and writes nothing in all ten.
- NuGet's config after an undo in forward order: #2501.
