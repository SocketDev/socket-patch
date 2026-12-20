# A second lock written by another tool while a patch is in place

Some tools write their first lock from another tool's: `bun install`
migrates `package-lock.json` and `pnpm-lock.yaml` into `bun.lock`,
`npm install` seeds `package-lock.json` from `yarn.lock`, `pnpm import`
converts an npm or Yarn lock. `rows.sh` patches a project under the first
tool, lets the second one write its lock, then runs the check, `vex`, a
dry scan and the undo, and a clean install by the second tool with a cold
cache. `sp.sh` runs the CLI against `../hapi.py`.

    python3 ../hapi.py 18601 log left-pad@1.3.0 &
    BIN=<cli> PORT=18601 ROW_HOME=<dir> ./rows.sh <work> npm bun vendored keep

Bun's cache is `$BUN_INSTALL/install/cache`, not under `HOME`, and it
holds a local tarball by its integrity: without `BUN_INSTALL_CACHE_DIR`
on an empty directory a frozen install passes over a deleted tarball.

12-20 19Z (#3017): vendored, `npm bun` (`keep` and `drop`), `pnpm bun` and
`yarn1 npm` (`keep`): the second lock carries the vendored tarball, the check and
`vex` read it as wired, each undo exits 0, deletes the artifact and
leaves the second lock naming it, and the clean install fails with
ENOENT. `yarn1 bun`: Bun refuses the migration. `npm pnpm-import`: pnpm
resolves from the registry, so the pin is dropped and only the dry scan
is wrong (`already_vendored`; comment on #2924). Hosted, `npm bun`: Bun
writes the patch URL as a registry tuple, `list` and `rollback` refuse it
until a hosted scan rewrites it; `npm pnpm-import`: the pin is dropped
and nothing is left to manage.
