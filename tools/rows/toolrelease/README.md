# A new release of a package manager beside the one the entries ran

A release no entry and no CI leg names is a lead: run the same rows with
both binaries and `diff` the outputs (replace the version in the first
line with `sed`). List the tool's hunt issues first (`R/issues?labels=pm:<tool>`; a version
in a title is one search word, so `2026.14` misses `2026.14.2`): the uv
hunt had filed #2533 (uv 0.12.22 and later write `revision = 5`) two weeks
before this directory's uv run found it again.

Which release is new: `npm view <pkg> time --json | tail` (bun, pnpm, vlt,
`@yarnpkg/cli-dist`, npm), `https://pypi.org/pypi/<tool>/json` (uv, poetry,
pdm, pipenv), then `grep` the entries for the version.

- **Bun**: `npm i bun@<v>`; the binary is `node_modules/bun/bin/bun.exe`
  (copy it to a `bin/bun`, link `bunx` to it, put that first on `PATH`).
  Rows: `../seqx.sh bun<label> <port> has-flag@4.0.0 supports-color@7.2.0`
  with `MODE=vendored` and `MODE=hosted` (a project under
  `$ROWS_HOME/proj/bun<label>/{proj,orig}` locked by that Bun);
  `../outside/bunrow.sh <port> control|member-tgz` with and without
  `LOCKB=1`; `bunagent.sh <cli> <work> hoisted|isolated` (an agent record
  in a workspace: apply, a clean reinstall, apply, vex, rollback). The
  repository's suites: `e2e_redirect_bun_build`, `e2e_vendor_bun_build`,
  `mode_migration_bun` with `--include-ignored`,
  `SOCKET_PATCH_BUN_E2E_REQUIRED=1` and `SOCKET_PATCH_BUN_E2E_VERSION=<v>`
  (a wrong version fails them, which shows they ran that Bun).
  `e2e_bun_lockb` with `SOCKET_PATCH_BUN_LOCKB_EXTENDED=1` needs
  `api.github.com` for a `github:` dependency: one test fails here under
  any Bun.
- **uv**: `scripts/uv-vex-matrix.sh <v>...` in the repository fetches each
  release from PyPI and replays the hosted and vendored real-uv suites
  (`UV_VEX_MATRIX_BIN_DIR` keeps the binaries, `TMPDIR` holds its log).
- **pnpm**: `npm i pnpm@<v>`, then `../pnpm/mk.sh` and `../pnpm/row.sh`.

On 585a105: Bun 1.5.0 beside 1.4.4, and pnpm 12.30.1 beside 12.29.0, give
the same output in every row. uv 0.13.17 and 0.14.0 fail three hosted
lanes that 0.12.17 passes: #2533.

Other releases by npm: `npm i vlt@<v>`, `@yarnpkg/cli-dist@<v>` (its
`bin/yarn.js`), and an older CLI, `@socketsecurity/socket-patch@<v>`.

`bunpatch.sh <scratch> <bun-version> <hosted|vendored>` (12-21): a Bun
project with an `overrides` entry and a `bun patch` of `ms` (the two
projects are built by hand: `bun install`, `bun patch ms@2.1.2`, an edit,
`bun patch --commit node_modules/ms`); `../hapi.py 8472 <log> has-flag@4.0.0
ms@2.1.2 left-pad@1.3.0`. Bun 1.5.0 and 1.4.4 write the same `package.json`,
`bun.lock` and patch file, and the rows are the same line for line.
Pipenv, Poetry and Bundler: the repository's own suites take the release
(`SOCKET_PATCH_PIPENV_E2E_VERSIONS`, `SOCKET_PATCH_POETRY_BIN` with
`…_POETRY_E2E_VERSION`, a wrapper directory with
`SOCKET_PATCH_BUNDLER_E2E_VERSION`); see `../pipenvpylock/README.md`.
