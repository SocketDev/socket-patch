# A `.yarnrc.yml` Yarn reads and the catalog reader does not (#3096)

Rows of entry 12-25 21Z. `../hapi.py` is the patch service (`HAPI_BERRY=<yarn.js>`,
serving `left-pad@1.3.0`); `ROWS_HOME` is a work directory with Yarn at
`$ROWS_HOME/yb` (`npm i --prefix $ROWS_HOME/yb @yarnpkg/cli-dist@<v>`). Do not export
a `YARN_BERRY` variable: Yarn reads every `YARN_*` variable as a setting and stops.

- `catmk_rc.sh berry <only|shared> <dir>`: `../catalog/catmk.sh` with one more input,
  `RC_EXTRA`, lines written into `.yarnrc.yml` before `catalog:`.
  `RC_EXTRA=$'enableTelemetry: false\n'` repeats a line the file already has.
- `rows.sh <binary> <port> <dir> <hosted|vendored>`: the scan and the `resolutions` it
  wrote; then, each in a fresh copy of the committable files with an empty cache: an
  immutable install, a plain install (which copy each member gets, what the install
  does to the lock), `vex`, a second scan, the undo against the files Yarn locked, an
  immutable install of what the undo left. It makes its run directory with `mktemp`
  and removes nothing.
- The `packageExtensions` rows are `../berry/extrow.sh` over a project with `got: 9.6.0`,
  `ms: ^2.1.3` and `packageExtensions: {"got@*": {dependencies: {ms: "^2.1.0"}}}`, with
  and without the repeated line, against `ms@2.1.3`.
- What Yarn itself makes of an rc file: `yarn config get nodeLinker` and
  `yarn config get catalog --json` in a directory with that file, a `package.json`
  and an empty `yarn.lock`.

12-25 on 585a105, Yarn 4.12.0: with the repeated line a hosted scan says `success`
and leaves out `left-pad@catalog:`; `yarn install --immutable` fails YN0028; `rollback`
and `vendor --revert` say `success` and drop a descriptor from the restored key. The
control passes every row.
