# A hosted pin over a Yarn berry install whose rc file sits above the repository root

`BERRY_JS=<yarn.js of npm i @yarnpkg/cli-dist@<v>> rows.sh <cli> <work-dir> [row ...]`
(L1137). Each row is a `git init` checkout at `<work>/<row>/outer/repo`; real
berry installs `has-flag@4.0.0` under `supports-color@7.2.0` with the row's
rc files in place. The lock is pinned by `scan --mode hosted` with the outer
rc moved aside (the scan refuses below such a file, so the pin is one a
colleague pushed), the rc comes back, and `vex` runs with no reinstall.

Rows: `own-default`, `own-store` (no rc above), `above-unrelated`,
`above-linker-pnpm`, `above-linker-nm`, `above-store` (the outer rc names a
store inside the project), `above-store-out` (a store beside the checkout).

On 585a105 six rows omit the package (`not_applied`, exit 1): the default
store and a `node_modules` tree are found by name whatever the linker reads
as, and so is a store inside the project. `above-store-out` attests
`not_affected`: that is #3037's own input (a store outside the project),
reached through another file.
