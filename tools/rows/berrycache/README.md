# A Yarn berry project that commits its cache (entry 12-25 15Z)

`rows.sh <label> <hosted|vendored>`: Yarn 4 on the node-modules linker
with `enableGlobalCache: false` and `.yarn/cache` tracked, as a project
whose CI runs `yarn install --immutable --immutable-cache` has it. Every
check is that CI install in a new clone of what is committed: before the
scan, with what the scan wrote committed, after `yarn install` and a
commit of the cache, with what the undo wrote committed, after `yarn
install` again. `vex` runs before and after the first reinstall.
`LINKER=pnpm` takes Yarn's pnpm linker; `CHECK=1` adds `--check-cache`.
`ROWS_HOME` holds `sp-main` and `hapi.py`; `BERRY_JS` is the `yarn.js` of
`npm i @yarnpkg/cli-dist@<v>`.

On 585a105 with Yarn 4.12.0, both modes: the scan rewrites `package.json`
and `yarn.lock` (and writes the artifact in vendored mode) and leaves the
cache alone. The CI install of exactly that fails closed with Yarn's own
YN0056 ("Cache entry required but missing"); `yarn install`, which the
scan's next steps name, swaps the zip (`ms-npm-…` for `ms-http-…` or
`ms-file-…`) and the CI install then lands the patch. The undo is the
same in reverse and ends on the first zip. Hosted `vex` exits 1 before
the reinstall and attests after it; vendored `vex` attests with
`vendored_tree_out_of_sync` before it.
