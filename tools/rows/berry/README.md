# Yarn berry rows: a descriptor declared outside the lock's dependency maps (#2966)

`extrow.sh <label> <port> <mode> <undo...> -- <pkg>[=<file>]...` runs one project under
`$ROWS_HOME/proj/<label>/proj` against `../hapi.py`: the scan, an immutable install, the undo, the lock
against the pre-scan lock, an immutable install again. `YBJS` picks the Yarn release (`npm i
@yarnpkg/cli-dist@<v>`; create the project with the same one: 4.19 migrates a 4.9 lock and rc file).

The projects of the 12-18 15Z entry, each with `nodeLinker: node-modules`, `enableGlobalCache: false` and
`unsafeHttpWhitelist: ["127.0.0.1"]`:

| Label | `package.json` dependencies | Besides | Patched |
|---|---|---|---|
| `berry-ext` | `@babel/parser: 7.20.0`, `@babel/types: ^7.20.0`, `got: 9.6.0` | nothing: Yarn's built-in extensions | `@babel/types@<locked>=lib/index.js`, `got@9.6.0=source/index.js` |
| `berry-parent` | `got: 9.6.0`, `ms: ^2.1.3` | `proj/<label>/.yarnrc.yml`: `packageExtensions: {"got@*": {dependencies: {ms: "^2.1.0"}}}` | `ms@2.1.3` |
| `berry-own` | the same | the same extension in the project's own rc file (the control) | `ms@2.1.3` |
| `berry-prune` | `bufferutil: 4.0.8`, `ms: 2.1.3` | own rc: `enableScripts: false`, `packageExtensions: {"ms@*": {dependencies: {semver: "^7.3.5"}}}` | `bufferutil@4.0.8` |
| `berry-prune-cat` (Yarn 4.19) | `bufferutil: 4.0.8`, `semver: "catalog:"` | own rc: `enableScripts: false`, `catalog: {semver: ^7.3.5}` | `bufferutil@4.0.8` |
| `berry-take` (Yarn 4.19) | root `mkdirp: "catalog:"`, member `mkdirp: ^0.5.5` | own rc: `catalog: {mkdirp: 0.5.6}`; `PRE` runs `scan --mode vendored` after the hosted scan | `mkdirp@0.5.6` |

Yarn's built-in extensions: `grep -o '\["[^"]*",{dependencies:{[^}]*}' node_modules/@yarnpkg/cli-dist/bin/yarn.js`.
`hapi.py` cannot serve an `@types/*` package (its tarball's top directory is not `package/`).

## A catalog in an rc file the project does not hold (#2968)

`catrow.sh <label> <port> <parent|own|home> [<catalog name>]` makes a project whose root declares
`ms: "catalog:"` (or `catalog:<name>`) with the catalog in the project's own `.yarnrc.yml`, one directory
above it, or the home folder's (`HOME` is the row's own). Then: the hosted scan, the `resolutions` it
wrote, `vex`, an immutable install, a plain install (what it leaves in the lock and in `node_modules`),
`vex` again, a second scan, the rollback. Needs Yarn 4.10 or later as `YBJS`.

12-18 17Z, Yarn 4.19.0: `parent`, `parent legacy` and `home` report `applied: 1`, write only
`ms@npm:^2.1.3`, fail the immutable install (YN0028) and lose the pin on a plain install; `own` and
`own legacy` route `ms@catalog:` too and install the patched file. Vendored mode (`extrow.sh` over the
same project) is clean.

## The cache-key refusal's remedy (#2969)

`y3row.sh <label> <port> <y3|y4>` scans `$ROWS_HOME/proj/<label>/proj` in both modes, prints each
refusal, re-runs `yarn install` with the named release (`npm i y3@npm:@yarnpkg/cli-dist@3.8.7
y4@npm:@yarnpkg/cli-dist@4.19.0` under `$ROWS_HOME/tools`) and scans again. A Yarn 3.8.7 project keeps
`cacheKey: 8`. The same project installed once with Yarn 4 gets `compressionLevel: mixed` and
`cacheKey: 10`; deleting that line and re-installing gives `10c0`, and the scan pins.
