# A lock that changes tool or format while a vendored patch is in place

`flavor.sh <work> <first> <second>` vendors `left-pad@1.3.0` under the first
tool (`npm`, `pnpm`, `yarn1`, `bun`), moves the project to the second (the
first lock deleted, the second tool's lock written fresh or by
`pnpm-import`), scans again, then runs the check, the undo twice and a clean
install. It prints the ledger's flavor and wiring kinds after each scan.
`UNDO="vendor --revert"` or `UNDO="remove pkg:npm/left-pad@1.3.0 --yes"`
picks the undo, `KEEP=1` leaves the first lock in place, `AFTER="<args>"`
runs one more command between the two undos (a remedy to try).

`row.sh <work> <vendored|hosted> <step...>` is the Yarn 1 to Yarn berry move
(the same `yarn.lock`, rewritten): `YBJS` is a berry `yarn.js`
(`npm i y4@npm:@yarnpkg/cli-dist@4.9.2`), and the stand-in needs
`HAPI_BERRY=$YBJS`. Berry is run with `YARN_ENABLE_IMMUTABLE_INSTALLS=false`
for the move, since `CI=1` makes its installs immutable.

    HAPI_BERRY=$YBJS python3 ../hapi.py 18611 log left-pad@1.3.0 &
    BIN=<cli> PORT=18611 ROW_HOME=<dir> ./flavor.sh <work> npm pnpm-import
    BIN=<cli> PORT=18611 ROW_HOME=<dir> YBJS=<yarn.js> ./row.sh <work> vendored scan check rollback status frozen

pnpm 8 to pnpm 10 has no script: `npm i pnpm8@npm:pnpm@8.15.9`, install and
scan with `node .../pnpm8/bin/pnpm.cjs`, then `pnpm install
--no-frozen-lockfile` with the newer pnpm (it writes the lock as 9.0 and
keeps the vendoring), then the undo and `pnpm install --frozen-lockfile`.
A newer patch for the same release: a second `hapi.py` with `HAPI_SEED=1`
on another port.

12-20 21Z (#3018): after every move (npm to pnpm, Yarn 1, Bun; Yarn 1 to
npm, pnpm, berry; pnpm to npm; Bun to npm) the second scan keeps the first
tool's wiring record in the entry, and `rollback`, `remove` and `vendor
--revert` unwire the new lock and keep the artifact and the entry on every
run; `repair`, the prune and a hosted takeover do not clear it, a newer
patch does. The undo before the second scan is clean. pnpm 8 to 10: the
undo removes the override and leaves the importer on the tarball, and the
frozen install fails, with or without a second scan. `npm npm` (the lock
written again) is the control. Hosted, Yarn 1 to berry: clean. `pnpm bun`:
Bun copies the override of `pnpm-workspace.yaml` into `package.json` and
its lock (#3017's state; its comment).
