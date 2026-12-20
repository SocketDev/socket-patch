# A hosted pnpm 8 pin through an upgrade to pnpm 10

`hosted.sh <work> [dep|trans]` pins `left-pad@1.3.0` (or `ms@2.1.2` below
`debug`) in a pnpm 8 lock (6.0), lets pnpm 10 write the lock again, then runs
`list`, `vex`, a dry and a wet hosted scan, a frozen install with a cold
store, `rollback`, the install again, and a diff against a pnpm 10 lock of
the unpatched project. `PNPM8` is a pnpm 8 `pnpm.cjs`
(`npm i pnpm8@npm:pnpm@8.15.9`); `BIN`, `PORT`, `ROW_HOME` as
`../migrate/sp.sh`; start `../hapi.py $PORT <log> left-pad@1.3.0 ms@2.1.2`.

12-20 23Z, `dep`: pnpm 10 ignores the 6.0 lock ("Ignoring not compatible
lockfile") and resolves from the registry, so the pin is dropped, as the
first scan's warning says. Nothing is listed, the rescan pins the 9.0 lock
and writes `trustLockfile`, the frozen install is patched, and the undo
leaves the lock identical to pnpm 10's own and removes
`pnpm-workspace.yaml`. Clean. `trans` was not run.
