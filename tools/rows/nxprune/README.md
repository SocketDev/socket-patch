# Nx's pruned deploy output after a scan (#3121, entry 12-28 15Z)

`rows.sh <work> <cli> <npm|pnpm> <vendored|hosted>`: an Nx workspace (`nx`
and `@nx/js` 24.2.1 from the registry) whose app `api` depends on `PKG`.
The control (`nx run api:prune-lockfile`, then the frozen install over the
output directory alone, on a cache of its own), the scan against
`../hapi.py`, a reinstall, `vex`, then the same step again: what Nx's log
says, the size of the output's lock against the root's, the frozen
install, and which copy the output installs. `PLAIN=1` adds a regular
install with no `CI` in the environment (what Nx's generated Dockerfile
runs: `RUN pnpm install`), `REMEDY=1` the frozen install with
`.socket/vendor` beside the output, `HUMAN=1` the scan's own lines.
`PKG=is-number@6.0.0 TOP=is-odd@3.0.1` makes the patched release
transitive. `USEROVERRIDE=1` is the control without socket-patch: the
project's own override of `PKG` to a tarball under `vendor/`. For another
pnpm, put a shim first on PATH.

On 585a105:

| Tool, mode | Nx's prune | frozen install of the output | regular install |
|---|---|---|---|
| pnpm 10.28.0 and 12.31.0, vendored, a declared dependency | falls back to the whole root lock ("was not found in the root lock file", "run a regular install instead"), exit 0 | exit 1, `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH` | exit 0, the upstream file |
| pnpm 12.31.0, hosted | the same fallback | exit 1 | exit 1, `ERR_PNPM_MISSING_NAMED_REGISTRY` |
| pnpm 10.28.0, hosted | prunes, keeps the tarball URL | patched | patched |
| pnpm 10.28.0, vendored, transitive | prunes and ships the tarball (`local_path_modules/`) | patched | patched |
| pnpm 12.31.0, vendored, transitive | the same | exit 1, `ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED` | exit 1 |
| npm 10.9.9, vendored | prunes, keeps the `file:` entry | `ENOENT`; patched with `.socket/vendor` | the same |
| npm 10.9.9, hosted | prunes, keeps the URL | patched | not run |
| pnpm 10.28.0, the user's own override | the same fallback as vendored | exit 1 | not run |

With the override added to the output's `pnpm-workspace.yaml` and
`.socket/vendor` beside it, a regular `pnpm install` installs the patch
(run by hand, not a row).

Nx's notice shows only with `--output-style=static`; under `CI=1` the task
prints "2 tasks: 2 succeeded".
