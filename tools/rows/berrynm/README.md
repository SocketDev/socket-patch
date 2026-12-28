# Agent mode over a Yarn berry node-modules install under a layout setting (entry 12-28 11Z)

`rows.sh <dir> <cli>` with `YBJS=<yarn.js>` (`npm i @yarnpkg/cli-dist@4.9.2`):
a workspace root and two members `a` and `b`, each on `left-pad@1.3.0` and
`is-odd@3.0.1`, installed under `RC` (lines appended to `.yarnrc.yml`).
Agent records for `left-pad` and `is-number` are staged at the root by
`../stage.py`; then `apply --offline` from the root, the copies on disk
with their link counts, which bytes each member loads, Yarn's global store
(`$HOME/.yarn/berry/store`, with `HOME` inside the work directory),
`apply --check`, `vex`, `yarn install` again, `rollback --offline`.
No patch service.

On 585a105, Yarn 4.9.2, each clean (every copy patched, both members load
the patched bytes, `yarn install` leaves them, the undo restores them, no
file of the global store holds the patch):

- no setting: one hoisted copy of each package;
- `RC='nmHoistingLimits: workspaces\n'`: a copy in each member's
  `node_modules`; `apply` reports 4 applied;
- `RC='nmHoistingLimits: dependencies\n'`: `is-number` below each member's
  `is-odd`;
- `RC='nmMode: hardlinks-global\n'`, alone and with
  `nmHoistingLimits: workspaces`: each installed file is a link into the
  global store (2 or 3 links); after `apply` the patched files are regular
  files of their own;
- `RC='nmMode: hardlinks-local\nnmHoistingLimits: workspaces\n'`: the two
  members' copies are links of each other; both are patched and detached.
