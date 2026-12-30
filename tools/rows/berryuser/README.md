# The hosted Yarn berry undo and the registry the user's settings name (L1594, L1595; entry 12-30 05Z)

`BERRY_JS=<yarn.js of npm i @yarnpkg/cli-dist@<v>>` for both scripts.
Each unsets the ambient `npm_config_*` and `YARN_*` variables first.

## A mirror of the default registry (`rows.sh`)

`rows.sh <cli> <work> <tools/rows> [row ...]` starts `../hapi.py`
(`has-flag@4.0.0`) and `../bunuc/rewritemirror.py`. Rows by where
`npmRegistryServer` names the mirror: `public` (nowhere), `project`
(`.yarnrc.yml`), `home` (`~/.yarnrc.yml`), `env`
(`YARN_NPM_REGISTRY_SERVER`). Each: berry installs `supports-color@7.2.0`,
a hosted scan pins `has-flag`, `rollback` (`UNDO="remove …"`), the lock
and `package.json` against what berry wrote, how many requests the undo
sent the mirror, `yarn install --immutable` from a cold cache.
`CLOSED=1` runs the undo behind a dead proxy.

On 585a105, Yarn 4.12.0: every row restores both files byte for byte and
the cold immutable install passes. The three mirror rows ask the mirror
once, also behind the dead proxy; the `public` row behind it is refused
(`hosted_restore_refused`, the request to `registry.npmjs.org` named).

## A scope registry that wants a token (`scope.sh`)

`scope.sh <cli> <work> <tools/rows> <plain|squat> [row ...]` starts
`../bunuc/privreg.py` and `../hapi.py` for `@acme-rows/pkg@1.0.0`
(`SOCKET_NPM_REGISTRY` names the stand-in's `/npmjs/`). Rows: `project`,
`home` (the token literal under `npmScopes.acme-rows`), `project-env`,
`home-env` (`npmAuthToken: "${ACME_TOKEN}"`).

`hapi.py` asks berry for the upstream checksum in a project of its own,
which knows no scope: the script gives that berry a `HOME` whose
`.yarnrc.yml` names it. Without that the stand-in dies at start and
every scan reports `api_batch_failed`.

On 585a105 all four rows: the scan pins, the undo asks the scope
registry with no `Authorization` (401), then the default registry (404),
and exits 1 with `hosted_restore_refused`. That is #2766 (a decision),
whose "Not run" list names a token under `npmScopes.<scope>`. The
stand-in's package is one no patch exists for; for a public scoped
package behind such a registry the default registry answers, which is
#2766's own table. `squat` was not run.
