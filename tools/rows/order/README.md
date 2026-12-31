# The same command twice: does it print, and write, the same? (entry 12-26 05Z, #3098)

`rollback` builds its targets out of `HashMap`s, so its per-copy events (`--json`), its plain
`Failed to roll back` block and its `--silent` error lines came in another order on every run.
These rows ask the same of every command, and of the files a hosted scan writes.

- `repeat.sh <n> <tree> <label> <args...>` (`BIN`, `W`): the CLI `<n>` times, each in a fresh copy
  of `<tree>`; prints the exit codes and how many distinct stdouts and stderrs the runs gave
  (timestamps and VEX ids replaced). Trees used: a real npm project of six packages with one
  record each staged by `../stage.py` (fresh, applied, and applied with three files edited by
  hand), and a virtualenv of four packages with one record each (the release-variant branch).
- `hosted_rows.py <rows-home> <pm>...` (`N`, `EXTRA_ENV`): on a copy of each bench fixture
  (`../bench/README.md`): scan, scan again, `list`, `vex`, the undo's dry run, the undo, a third
  scan; `details.pinChanged` of each scan; whether each envelope's `summary` equals its events;
  whether the events are in purl order; then repeats of the scan, the undo, `list` and `vex`,
  as `--json` and plain. The undo of the npm family needs `../pairdiff/npmreg.py`
  (`EXTRA_ENV="SOCKET_NPM_REGISTRY=http://127.0.0.1:<port>"`); without it every tool but Hatch,
  Gradle and Maven fails the undo alike (`hosted_restore_refused`), which is still an order to
  compare.
- `sibling_pins.py <rows-home> <pm>...`: `pinChanged` when a scan adds pins beside one already
  in the lock: a scan capped at one new patch, then an uncapped one and its dry run.
- `tree_repeat.py <rows-home> <pm>...` (`N`): N fresh copies, a hosted scan in each, a digest
  of every file; then a second scan and the undo. Serve the fixtures at `--scale 0.4` for 5 to
  24 pins a tool.
- `peers.sh <fixture> <name>` (`R`, `T`, `BIN`): a workspace whose members `a` and `b` resolve
  `use-sync-external-store` 1.2.0 under `react` 17.0.2 and 18.2.0 (two store entries of one
  release, each linked by a member), with a record staged for it; prints the package's events
  for `apply` (dry, wet, again, `--check`) and `rollback` (dry, wet). Build the fixture with
  `CI=1 pnpm install` or `bun install --linker isolated`.

12-26 on 585a105: every agent command prints one output in six runs but `rollback`, whose
`--json` (wet, dry, `--preserve-state`, nothing applied) gives six, and whose failure lines give
three to five (#3098; with the fix, one). Hosted mode, 21 tools: one output and one tree in
every row; `pinChanged` is `true` for a new pin, `false` for one in place, `true` again after
an undo; every `summary` equals its events. `peers.sh`: pnpm 10.28.0 and Bun 1.4.5 both report
the package twice (#2495).

Search the issues for the symptom before a row like `peers.sh`: #2495 had this repro, word for
word, three weeks earlier.
- `variants.py <cli> <work dir> [N] [good|drift|missing ...]` (entry 12-31 09Z): one script for the
  agent rows, on a hand-made project (eight npm packages, five patched files and four
  advisories a record, so `manifest.patches`, `files` and `vulnerabilities` each have an order
  to lose): twelve steps (`apply --check`, a dry run, `apply`, `apply` again, `list`, `vex`,
  `vex --no-verify`, the rollback's dry run, `rollback --json`, `rollback` again; `--json` and
  plain), N times each on a fresh copy at one path, as it is, with four files edited by hand
  and with a package and a blob gone. Prints the distinct outputs and trees a step. On 585a105,
  N = 12: `rollback --json` 12 of 12 in each variant and the plain `Failed to roll back` block
  2 of 12 under `drift`, which is #3098; every other step one output, every step one tree.

