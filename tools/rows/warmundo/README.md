# The undo over the node_modules that installed the patch (#3085; entry 12-24 23Z)

`rollback` says unwired packages keep their patched bytes "until the next
package-manager install". These rows run that install, over the same
`node_modules`, against the real tool. `ROWS_HOME` holds `sp-main` (the
built binary); `../hapi.py <port> <log> ms@2.1.3 supports-color@7.2.0` is
the patch service (port 8471 unless `PORT` says otherwise).

- `pnpm_warm.sh <label> <pnpm> <hosted|vendored> [rollback|remove|revert]`:
  after `../pnpm/mk.sh <label> <pnpm> -`. The scan, a plain and a frozen
  install over the tree, with `CLEAN=1` the clean reinstall the scan asks
  for (no `node_modules`, an empty store), the undo, the two installs
  again, `--force`, and with `CLEAN=1` an install without `node_modules`.
  After each step it prints the first line of `ms/index.js` and of chalk's
  `supports-color/index.js` as the project resolves them, with the store
  entry (a `find` takes the unlinked entry pnpm keeps for 7 days).
  `HUMAN=1` prints the undo's plain output too. Without `CLEAN=1` a pnpm
  that keeps the upstream copy after the scan never holds the patch, and
  the undo rows say nothing.
- `js_warm.sh <label> <npm|yarn1|bun> <hosted|vendored> [rollback|revert]`:
  the same for npm, Yarn 1 and Bun on a project it makes itself.
- `withdrawn_warm.sh <label> <pnpm>`: starts its own `hapi.py` (port 8475),
  scans, reinstalls clean, restarts the service with `HAPI_WITHDRAWN=<the
  ms patch>` and scans again: the pin is restored (`patch_withdrawn`), then
  the two installs.
- A pnpm release: `npm i pnpm@<v>` in a directory of its own, then its
  `node_modules/.bin/pnpm`.
- The red test of #3085 runs with `SOCKET_PATCH_PNPM_E2E_BIN=<pnpm>`: red on
  9.15.9, green on 10.28.0.

12-24 on 585a105, hosted, after `rollback`: pnpm 7.33.7, 8.15.9, 9.0.0,
9.15.9, 10.0.0, 10.9.0, 10.12.1 and 10.13.1 keep the patched package
through both installs (10.0.0 through `--force` too); 10.14.0, 10.15.0,
10.18.0, 10.24.0, 10.28.0, 11.0.3 (trustLockfile), 11.29.0 and 12.29.0
(registry route) replace it, as do npm 10.9.9 and Yarn 1.22.22. Vendored
pnpm (9.15.9, 10.28.0) replaces it: the patched release has another lock
key. Bun 1.4.5 keeps it and says so (`redirect_bun_reinstall_required`).
Not run: a workspace, Rush.

## The rest of the npm family (entry 12-25 01Z)

- `js_warm.sh` takes `BUNLINKER=isolated` (a `bunfig.toml` with
  `[install] linker = "isolated"`).
- `berry_warm.sh <label> <y4|y3> <hosted|vendored> <node-modules|pnp|pnpm>
  <global|local> [rollback|revert]`: a Yarn berry project it makes itself,
  with the release under `$ROWS_HOME/tools/node_modules/<y4|y3>` (`npm i
  y4@npm:@yarnpkg/cli-dist@4.19.0 y3@npm:@yarnpkg/cli-dist@3.8.7`) and a
  `hapi.py` started with `HAPI_BERRY=<y4's yarn.js>` on port 8472. The cell
  is read through `yarn node`.
- `vlt_warm.sh <label> <hosted|vendored> [rollback|revert]`: vlt from
  `$ROWS_HOME/tools/node_modules/.bin/vlt` (`npm i vlt`), with
  `--registry=https://registry.npmjs.org/` (registry.vlt.io is not
  reachable here) and a `HOME` of its own.

12-25 on 585a105, each clean: vendored npm 10.9.9 and Yarn 1.22.22 replace
the package on the install after `rollback`; vendored Bun 1.4.5 keeps it
and says so (`vendor_bun_reinstall_required`, on `rollback` and on `vendor
--revert`), and `bun install --force` restores the upstream package in
both modes. Bun's isolated linker replaces it in both modes (the patched
release has another entry under `node_modules/.bun`) and gets no advisory.
Yarn 4.19.0 replaces it: hosted under the node-modules linker (a global
and a local cache) and the pnpm linker (global), vendored under
node-modules (global). vlt 1.10.1: the undo removes
the patched copies itself and says `vlt install` is needed
(`redirect_vlt_reinstall_required`, `vendor_vlt_reinstall_required`); that
install lands the upstream package. Plug'n'Play and Yarn 3.8.7 are refused
by the scan, so there is nothing to undo.
