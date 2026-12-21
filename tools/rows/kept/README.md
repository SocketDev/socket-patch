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

- `other_bytes_for_a_committed_uuid`: the stand-in service fixes a uuid's
  bytes per project root for the life of the test process, so the row runs
  the binary through a link to the project (`alias_root`) after adding a
  file to the installed copy (`mutate_installed`; a member for a jar or
  nupkg). `SERVE=same` is the control, `OFFLINE=1` the offline rows,
  `ROWS=<state>:<command>,…` with the states `deleted`, `tampered`,
  `preserved`, `insync`. Maven's rows with other bytes are confounded:
  the row changes the local repository's jar, which Maven compares.
- `preserved_then_edited_then_undo`: `PRE` (default the preserving
  rollback; `none`), `EDIT=all|lock|none` (a newline appended to each
  wired project file), then each of `STEPS` (`OFF:` runs a command
  offline).
- `human_lines` (a vendored fixture) and `fresh_lines` (an unvendored one;
  `|` between sequences, `COMPACT=1`, `WIRING=1`, `SHOW=<rel>`): the output
  of `LINES`, and after each command what changed.

- `preserved_then_bumped`: `PRE` (default the preserving rollback; `none`;
  `fresh`: a never-vendored project), then `alpha` moves to 1.0.1 in the
  project's own files (`bump_alpha`, one edit per fixture), then each of
  `STEPS`. The tree is compared with a never-vendored project that had the
  same bump.
- `gitignore_probe_under_git_dir`: a git work tree one directory above the
  project (`AT_ROOT=1`: at the project), `RULE` in its root `.gitignore`
  (default `.socket/`), then `CMD` with `GIT_DIR` unset, absolute, absolute
  with `GIT_WORK_TREE`, relative, and another repository's.
- `vendor_in_a_pre_commit_hook`: a real `pre-commit` hook that runs
  `HOOK_CMD` (default `vendor --json --cwd proj`) and `git add -A`, in a
  main checkout and in a linked worktree (the fixture's parent directory is
  made one with `git worktree add --no-checkout` and `git worktree repair`).

12-21 07Z on 585a105:
- With `GIT_DIR` set (absolute as a linked worktree's hook gets it,
  relative, or another repository's) a project in a subdirectory is
  vendored over a `.socket/` or `vendor/` rule of the root `.gitignore`,
  and over a `state.json` rule: all ten fixtures (#3025). The real hook
  commits a lock that names artifacts the commit does not hold.
- A preserving rollback, then `alpha` bumped to 1.0.1, then `vendor`,
  offline `vendor`, the check, `repair` and each undo: no kept artifact is
  wired over the moved lock in any of the ten, and the rows equal a
  never-vendored project's. Gem and Maven skip the moved package with
  exit 0 and the other eight fail it with exit 1; the contract states each.

12-21 05Z on 585a105:
- `--maven-config=none`, then `--maven-config=auto`: every later `vendor`
  without the flag exits 1, and with two packages every undo leaves
  `.mvn/maven.config` (#3024). `ECO=maven COMPACT=1 LINES='vendor --json
  --maven-config none;vendor --json --maven-config auto;vendor --json;
  rollback --yes --json' … fresh_lines`.
- Other bytes for a committed uuid: refused by `vendor` and `repair` in
  all ten once the artifact is deleted or edited; never asked for in sync.
  After a preserving rollback the five backends of #3023 adopt them (its
  comment).
- `remove <purl> --preserve-state`: #3023's split again.
- A preserving rollback, a newline appended to each wired file, then
  `rollback`, `vendor --revert`, `remove` of each: right in all ten.
- A deleted or edited Maven jar: restored online, refused offline.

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
