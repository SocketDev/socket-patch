# pnpm projects with a `.pnpmfile.cjs`, and the lock's top-level key order (entry 12-25 15Z)

`rows.sh <label> <hosted|vendored> <noop|pin|ext>`: a readPackage hook
that touches another package (`noop`), that pins the patched release of
a transitive dependency (`pin`), or that widens its range (`ext`). The
copy the project (or `debug`) resolves is read after a frozen install
into an empty `node_modules`, a plain install, `pnpm dedupe`, and again
after the undo.

`order.sh <label> <none|pnpmfile|ext|patched|all>`: where a vendored scan
puts the lock's first `overrides:` section when the lock holds
`pnpmfileChecksum`, `packageExtensionsChecksum` or `patchedDependencies`,
and what `pnpm install`, `--lockfile-only`, `--fix-lockfile`, `dedupe`,
`add` and `update` each do to that lock on a fresh copy. `PM=1` pins the
pnpm on `PATH` in `packageManager`; `SHOW=<n>` prints each diff. Put
another pnpm first on `PATH` (`npm i --prefix <dir> pnpm@<v>`).

`route.sh <work-root> <cli> [<second cli>]`: the hosted registry route
over a lock with both checksums on pnpm 11.20 or later, and whether two
binaries write the same lock.

`ROWS_HOME` holds `sp-main` and `hapi.py` (`route.sh`: `HAPI`).

On 585a105: the hooks are clean (pnpm 10.28.0; the hosted pin is lost on
`pnpm dedupe` as the docs say of pnpm 9 and 10, #2764 for what stays).
The key order is #3092: the scan writes `overrides:` after the three
keys, pnpm before them, so every command but a frozen or plain install
moves the section (pnpm 9.15.9: the plain install too); 10.28.0, 11.29.1
and 12.30.1 the same. The hosted route and the Rush writer are right.
