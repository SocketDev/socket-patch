# A pnpm lock written under a setting that changes its shape (entry 12-28 09Z)

`rows.sh <dir> <cli> <vendored|hosted|agent> [rollback|remove|revert]`,
against `../hapi.py`: one package, locked by the pnpm on `PATH` under the
settings given in `PNPMWS` (appended to `pnpm-workspace.yaml`) or `NPMRC`.
The scan, a plain `pnpm install` over it (does pnpm rewrite the lock, and
which bytes are installed), `vex`, `vendor --check`, `apply --check`, a
frozen install in a fresh clone, the undo, the tree against the first
commit, a frozen install of the undone tree. `PKG` and `TOP` make the
patched release a transitive one (`PKG=is-number@6.0.0 TOP=is-odd@3.0.1`).
Another pnpm: `npm i pnpm8@npm:pnpm@8.15.9` and a shim named `pnpm` first
on `PATH`. Give each run its own `PORT`.

On 585a105 (undo: `rollback`; `remove` once, on a vendored row):

- `PNPMWS='lockfileIncludeTarballUrl: true\n'` (pnpm 10.28.0; vendored
  and hosted, direct and transitive) and
  `NPMRC='lockfile-include-tarball-url=true\n'` (9.15.9; vendored,
  direct): every registry entry carries
  `tarball: https://registry.npmjs.org/…`. The scan pins, pnpm rewrites
  nothing, the clone installs the patch, `vex` attests, and the undo puts
  the upstream `tarball:` back byte for byte.
- `PNPMWS='resolutionMode: time-based\n'` (10.28.0) and
  `NPMRC='resolution-mode=time-based\n'` (9.15.9, 8.15.9): pnpm 9 and 10
  write `time: {}`; pnpm 8 writes a `time:` map keyed like `packages:`
  (`/left-pad@1.3.0: '2018-…'`), for direct dependencies only. Neither
  mode reads or moves the section, pnpm 8 accepts the key the vendored
  lock no longer has under `packages:`, and the undo is byte for byte.
- pnpm 8.15.9 and 9.15.9, hosted, no setting: a plain `pnpm install` over
  an installed tree keeps the upstream bytes, and `vex` refuses
  (`not_applied`). The scan's own warning says so and names the clean
  install; pnpm 10.28.0 reinstalls by itself.
