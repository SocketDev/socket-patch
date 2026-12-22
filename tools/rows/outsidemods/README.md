# A hosted pin over an install that a project file sends outside the project

`rows.sh <cli> <work-dir> [yarn1|pnpm|berry ...]` (#3037). Per tool, projects
that differ in one setting: the default folder, one inside the project, one
that climbs out (and for Yarn 1 an absolute one). The real tool installs
`has-flag@4.0.0` (for berry as a dependency of `supports-color@7.2.0`),
`scan --mode hosted` pins the lock against `../hapi.py`, and `vex` runs with
no reinstall, so the installed copy is still the registry's.

- Yarn 1: `.yarnrc` `--modules-folder deps | ../deps | <absolute>`
- pnpm: `.npmrc` `modules-dir=deps | ../deps`
- berry (`BERRY_JS=<yarn.js of npm i @yarnpkg/cli-dist@<v>>`, not a `YARN_`
  name: berry reads those as settings): `nodeLinker: pnpm` with
  `pnpmStoreFolder: store | ../shared`

On 585a105 the default and inside rows omit the package (`not_applied`,
exit 1). The four outside rows exit 0 and write `not_affected`: the crawler
honors each setting only inside the project and `vex` reads "no copy found"
as "nothing installed". The Composer twin (`config.vendor-dir`) is omitted
as `composer_install_unread`; a gem path outside the project is read for
verification.

The red tests are in `entries/refactor/20261222T011734Z.patch`: one for
Yarn 1 and one for pnpm beside the Composer test in the CLI's
`tests/e2e_vex_lockfile/`. Berry has no hermetic test.

Agent mode over the same projects (`scan --mode agent` against
`../emptyapi.py`): "1 package from project lockfiles is not yet installed
(lockfile-only)", exit 0.
