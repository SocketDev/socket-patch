# Rows on a patch that changes its package's dependencies

A patch can rewrite its package's own manifest: an npm `package.json`, a
wheel's `METADATA`. The rows give every writer a patch that adds a
dependency (or moves a range, or drops one) and ask the real tool what it
then installs (#2980; Yarn 1 alone refuses: #591).

- `deprow.sh <tool> <mode> <port> '<dependencies json>' [marker line]`:
  one project locked by npm, pnpm, Bun, Yarn 1 or Yarn berry
  (`{"dependencies":{"is-odd":"3.0.1"}}`), against `../hapi.py` with
  `HAPI_DEPS` and `HAPI_MARKER`. The scan in hosted or vendored mode, a
  frozen install and a plain install in fresh copies with empty caches,
  `require('is-odd')`, `vex` or `vendor --check`, the undo against the
  pre-scan files, a frozen install of the undone state. `ROWS_HOME` holds
  `sp-main` (the CLI) and, for berry, `tools/` with `@yarnpkg/cli-dist`.
  `PRELOCK` runs a command on the project before the scan (strip the
  lock's integrity lines, for the twin of #2848). Give each row its own
  port: two stand-ins on one port leave one row without a service.

  ```
  ROWS_HOME=<dir> ./deprow.sh npm hosted 8621 '{"ms":"2.1.3"}' "/* socket-patched */ require('ms');"
  ROWS_HOME=<dir> ./deprow.sh berry vendored 8658 '{"is-number":"^7.0.0"}'
  ROWS_HOME=<dir> ./deprow.sh yarn1 hosted 8682 '{"is-number":null}'      # #2910
  ```

- `pydeprow.sh <work-dir> <cli> [uv po rq rh]`: idna 3.6 through uv,
  Poetry, a plain `requirements.txt` and a hashed one, against
  `../pypi/pyapi.py` with `PYAPI_REQUIRES` (default `sniffio==1.3.1`) and
  `PYAPI_MARKER`. Both modes: the scan, the tool's install of the written
  files into an empty environment, `import idna`, `vex` or
  `vendor --check`, the undo.

- `agentrow.sh <work-dir> <cli> [npm pnpm bun yarn1]`: agent mode. An
  offline record staged by `stage_dep.py` (it patches
  `package/package.json` and `package/index.js` of the installed copy),
  then `apply --offline`, `require`, `vex --offline`, the tool's install,
  `rollback --offline`.

What re-resolves after a vendored scan was tried by hand from a fresh copy
of the scanned state (`<row>/frozen1` without `node_modules`):
`pnpm install --fix-lockfile`, `pnpm dedupe` and `pnpm update <pkg>` add
the dependency and keep the pin; `pnpm install`, `pnpm install --force`,
`bun install` and `bun install --force` change nothing; `bun update <pkg>`
returns the entry to the registry.

A row's project directory is undone at the end of the row: read the
scanned state from `frozen1` or `plain1`.
