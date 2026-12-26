# One merge, before and after, over variants of a bench fixture (entry 12-26 01Z)

For a merge that rewrites how files are read or edited "without changing the result"
(#2801, #2804, #2805, #2807: the batching and reuse merges of 12-14). The CLI is built at
the merge and at its parent, and both run the same commands on copies of one fixture, each
copy changed by a variant first. `depbump/prpair` asks the same of a handful of real
installs; this asks it of many file shapes on the bench's synthetic projects.

- `chain.sh` (`PAIR_HOME`): builds the CLI at each revision in ONE extra worktree
  (`git worktree add --detach $PAIR_HOME/pair <rev>`), so the dependencies compile once:
  166 s for the first binary, 71 to 78 s for each of the next six. Edit its list of
  `label:rev` pairs.
- Fixtures: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale <s> --work-dir
  $ROWS/fx/<pm> > $ROWS/fx/<pm>.serve.log &` (see `../bench/README.md`). Scales used:
  gradle 0.2 (5 patches), pnpm 0.05, vlt 0.1, uv and pylock 0.25, nuget 0.12, cargo 0.2
  (3 each).
- `pairdiff.py <rows> <pm> <variants.py> [--env K=V] [--only a,b] <label=binary>...`: per
  variant and binary a fresh copy of the fixture, the variant applied, then the variant
  file's `STEPS` with the environment `serve` printed. Prints one `ROW` per variant: which
  steps differ from the first binary in exit code, stdout, stderr or the files left, and
  the first binary's exit codes (`(tree as at start)` when a step left the project as the
  variant made it). Each step's output is kept under `<rows>/work/<pm>/<variant>/<label>/`.
  It replaces paths, times, loopback ports and a VEX document's `@id`, sorts the events of
  a JSON envelope (`rollback --json` lists them in an order that changes from run to run)
  and reads a link by its target (a hosted vlt scan removes the stale store copies, which
  leaves dangling links).
- `readrows.py <rows> <pm> <label>`: what one binary answered, a line per variant, with a
  flag where a second scan wrote again, a dry run or `vex` wrote, or a scan reported new
  pins and changed nothing. Read it after a clean differential: the rows are still a list
  of main's own answers.
- `npmreg.py <port> <lock>...`: a stand-in npm registry that answers each release with the
  integrity the fixture's own lock holds, for the hosted undo of pnpm and vlt
  (`--env SOCKET_NPM_REGISTRY=http://127.0.0.1:<port>`). Without it the undo fails
  `hosted_restore_refused` in every binary alike. The PyPI, NuGet and Cargo undo need
  their own (`../bench/README.md` names the variables); not written.
- Variants: `v_gradle.py` (42: the lock's line endings, BOM, final newline, a repeated or
  indented entry, the patched version already locked beside the base, a higher or lower
  version, buildscript, settings and legacy locks, a subproject; declarations by map, in
  Kotlin, by range, prefix, `latest.release`, `strictly`, a classifier, a catalog, a
  constraint, a platform, a variable, an included build, verification metadata),
  `v_shapes.py` (uv 22, pylock 18, nuget 25, cargo 25; it picks by the lock the fixture
  holds), `v_vlt.py` (25), `v_agent.py` (15, for the pnpm and vlt stores: records staged
  with `../stage.py`, then a second, a drifted, an already patched, a linked or a
  read-only store copy, a missing blob, a record for an absent release).
- `route/`: the pnpm registry route, which the bench's service does not offer.
  `mkproj.sh <label> <pnpm> <package.json> [workspace body]` (`ROUTE_HOME`) locks a project
  with a real pnpm (pin it: `"packageManager": "pnpm@12.29.0"`); `route.py <home> <pnpm>
  <port> <set> <label=binary>...` scans every project through `../hapi.py` on `<port>`
  with each binary, under three spellings of the lock, compares the files, then asks the
  real pnpm for a frozen install of the last binary's lock. A lock without pnpm 12's first
  document fails that install with or without a scan: its rows are no rows.
- `gradlefuzz/scratch_lock_edits.rs`: append to core `gradle/locks.rs`; 2,000,000
  generated locks and edit lists through `LockEdits::apply` and through the ordered
  single edits, and through the rewrite as it was before #2804
  (`cargo test -p socket-patch-core --lib scratch_batch_matches_ordered_edits -- --nocapture`,
  38 s after the build).

12-26 on 585a105: #2804 over 42 Gradle variants: the binaries differ in three, each a change
the merge names (a lock whose first entry follows a BOM is now pinned and restored; a merge
that drops an unterminated last line no longer leaves a final newline). #2805 over 25 vlt
variants and 24 routed pnpm rows, #2801 over 90 uv, pylock, NuGet and Cargo variants, #2807
over 30 store rows: no step differs. pnpm 12.29.0 installs main's routed lock frozen in 16
rows and leaves it byte for byte on a relock.
