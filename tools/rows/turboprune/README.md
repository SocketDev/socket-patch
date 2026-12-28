# Turborepo's Docker recipe after a scan (#2489's comment, entry 12-28 15Z)

`rows.sh <work> <cli> <npm|pnpm|yarn1|bun> <vendored|hosted|agent>`: a
workspace of two apps and one package, locked and installed by the real
tool, patched in `<mode>` against `../hapi.py` (agent: a record staged by
`../stage.py`), then `turbo prune web --docker` and the recipe's layers:
the frozen install over `out/json` alone on a cache of its own, `out/full`
copied over it, and `vex`, `apply --check`, `vendor --check` there.
`TURBO` is the turbo binary (`npm i turbo`). `PRE=1` runs the same layer
before the scan, `PLAIN=1` the plain install too, `REMEDY=1` the frozen
install with `.socket/vendor` copied beside `out/json`, `HUMAN=1` prints
the scan's own lines. For another pnpm, put a shim first on PATH.

`docker.sh <work> <cli>`: the recipe as a real `docker build --network
none` on `node:22-slim` (npm; the app's only dependency is the vendored
one; `TURBOBIN` is the platform binary, copied into the build context),
then with `COPY --from=<prune stage> /app/.socket/vendor ./.socket/vendor`
before the install.

On 585a105, turbo 2.11.17, npm 10.9.9, pnpm 10.28.0 and 12.31.0, Yarn
1.22.22, Bun 1.4.5:

- vendored: the pruned lock keeps the `file:.socket/vendor/…` entry and
  `out/` holds no file of `.socket/`. The install over `out/json` fails on
  each tool (`ENOENT`; Yarn: "Tarball is not in network"; pnpm 12:
  `ERR_PNPM_TARBALL_READ_LOCAL_TARBALL`); with `.socket/vendor` copied it
  installs the patch, and `vex` and `vendor --check` pass in the image. The
  real build fails at `RUN npm ci` and passes with the `COPY` line.
- hosted: clean on each tool. `out/json` holds the `.npmrc` and the
  `pnpm-workspace.yaml` the scan wrote; pnpm 12's override to a registry
  of its own survives the prune.
- agent: `out/` holds no `.socket/`, so the image is the upstream install
  and `apply --check` there says "No patch manifest found" (exit 0), as in
  any image without `.socket/`.

A warm npm cache hides the vendored failure: `npm ci` takes the missing
tarball from its cache by integrity. The image rows use caches of their own.
