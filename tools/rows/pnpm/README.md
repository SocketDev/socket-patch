# pnpm rows against real pnpm

Shell rows for vendored and hosted mode on a project locked by a real pnpm,
with `../hapi.py` as the patch service. Set `ROWS_HOME` to a work directory
that holds `sp-main` (the built binary; `sp-old` too for `dif.sh`). Install
a pnpm release with `npm i pnpm@<v>` and pass its `node_modules/.bin/pnpm`.

- `mk.sh <label> <pnpm> <workspace-yaml-body>`: a project (`chalk@4.1.2`,
  `ms@^2.1.3`) under `$ROWS_HOME/tar/<label>`, with its lock and a copy of
  the pre-scan files. `'lockfile:\n  integrityTarget: tar\n'` gives a
  tar-integrity lock; add `  format: v13` for a 13.0 lock on pnpm 12.
- `row.sh <label> <pnpm> <vendored|hosted>` (`PORT`, a running `hapi.py`):
  the scan, a frozen install in a fresh copy with an empty store, a relock,
  a second scan, `vendor --check`, the undo compared byte for byte.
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
  first `vendor --revert`, a dry run; a frozen install after each.
- `dif.sh <label> <vendored|hosted>`: the same steps with `sp-old` and
  `sp-main`, reporting any difference in exit code, files or envelope. It
  expects `hapi.py` on 8473 and a newer-patch one (`HAPI_SEED=1`) on 8474;
  two ports are two patch origins, so use `seq.sh` for a hosted undo.
