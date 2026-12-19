# pnpm rows against real pnpm

Shell rows for vendored and hosted mode on a project locked by a real pnpm,
with `../hapi.py` as the patch service. Set `ROWS_HOME` to a work directory
that holds `sp-main` (the built binary; `sp-old` too for `dif.sh`). Install
a pnpm release with `npm i pnpm@<v>` and pass its `node_modules/.bin/pnpm`.

- `mk.sh <label> <pnpm> <workspace-yaml-body>` (`-` for no workspace file:
  pnpm 7 and 8 then lock a single package, which is all the 5.4 and 6.0
  backend takes): a project (`chalk@4.1.2`,
  `ms@^2.1.3`) under `$ROWS_HOME/tar/<label>`, with its lock and a copy of
  the pre-scan files. `'lockfile:\n  integrityTarget: tar\n'` gives a
  tar-integrity lock; add `  format: v13` for a 13.0 lock on pnpm 12.
- `row.sh <label> <pnpm> <vendored|hosted>` (`PORT`, a running `hapi.py`):
  the scan, a frozen install in a fresh copy with an empty store, a relock,
  a second scan, `vendor --check`, the undo compared byte for byte.
  Hosted `vex` runs in the fresh copy with the API flags (a pin has no
  local record). A workspace body with `blockExoticSubdeps`, `trustPolicy`,
  `minimumReleaseAge`, `strictDepBuilds` and `verifyDepsBeforeRun` passes
  both modes on pnpm 10.28 (entry 12-18 23Z).
- `bump.sh <label> <pnpm>` (`MOVE=<pkg@version>`, `WD`): vendored, then
  `pnpm add $MOVE`; the frozen install, `vendor --check`, the re-scan, the
  undo against the same change made to the unpatched project (#2924).
- `seq.sh <label> <pnpm> <port> <pkg>...` (`PKGS2`, `TAG`): starts its own
  `hapi.py`; vendored, a newer patch of the same releases (`PKGS2` limits
  which), then `vendor --revert`, `rollback` and `remove`, and what each
  leaves (#2926).
- `undo.sh <label> <seq-dir> <port> <pkg>...` (`BINS`, default `sp-main
  sp-fix`; `DEP`, `PARENT`): after `seq.sh`, each undo from its
  `proj-at-newer` with every binary: `rollback`, `remove` of the
  dependency, `remove` of the dependent first (#2960), the leftovers of a
  first `vendor --revert`, a dry run; a frozen install after each. `PN` is
  the pnpm of those installs; `INPLACE=1` runs in the seq directory's own
  `proj` (a 5.4 or 6.0 lock holds the override as an absolute path).
- `addsince.sh <label> <pnpm> <port>` (`PKG`, `ADD`, `BINS`, `NONEWER`, `SETTLE`,
  `INPLACE`): a vendored transitive dependency, then `pnpm add` of the same
  release, then each undo against the same add on the unpatched project
  (#2961). `SETTLE=1` runs the plain `pnpm install` that moves the new
  dependency onto the tarball; without `NONEWER=1` a newer patch follows
  (#2962). pnpm 9 needs `ADD='-w has-flag@4.0.0'`.
- `addhosted.sh <label> <pnpm> <port>` (`PKG`, `ADD`, `BINS`, `SETTLE`): the
  hosted twin of `addsince.sh`: a hosted pin of a transitive dependency,
  `pnpm add` of the same release, `vex`, a re-scan, `rollback` and `remove`
  against the same add on the unpatched project. pnpm 10 drops the pin on
  the add, so nothing is left to undo but `trustLockfile: true` (#2764).
- `dif.sh <label> <vendored|hosted>`: the same steps with `sp-old` and
  `sp-main`, reporting any difference in exit code, files or envelope. It
  expects `hapi.py` on 8473 and a newer-patch one (`HAPI_SEED=1`) on 8474;
  two ports are two patch origins, so use `seq.sh` for a hosted undo.

`moddir.sh <work-dir> <cli>`: 24 spellings of pnpm's modules directory
(`modules-dir` in `.npmrc`, `modulesDir` in `pnpm-workspace.yaml`: quoted,
`${VAR}`, a comment, a repeat, a section, kebab and snake case, a flow
root, a multi-line and a block scalar) through a real `pnpm install`, then
an offline agent `apply` of a hand-written left-pad record. 12-19 23Z, pnpm
10.28: pnpm installs under 22, and `apply` patches the installed copy in
each (the crawler reads pnpm's own install record).
