# A dependency declared through a catalog

Rows for the twins of #2935 (a Yarn berry undo that dropped a
catalog-resolved descriptor), entry 12-18 05Z. `../hapi.py` is the patch
service (`HAPI_BERRY=<yarn.js>` for berry); `ROWS_HOME` is a work
directory, `YARN_BERRY` the `yarn.js` of `npm i @yarnpkg/cli-dist@<v>`.

- `catmk.sh <pnpm|bun|berry> <only|shared> <dir>`: a workspace the real
  tool locked. `packages/a` declares `left-pad` as `catalog:` (1.3.0 in
  the catalog); with `shared`, `packages/b` declares `^1.3.0` as well, so
  one lock entry serves both.
- `catrows.sh <binary> <port> <dir> <hosted|vendored>`: the scan, a frozen
  install in a fresh copy with an empty cache (does each member get the
  patched file?), `vendor --check`, `vex`, a rescan, the undo compared
  byte for byte with the files the tool locked, a frozen install after it.

pnpm 10.28.0, Bun 1.4.4 and Yarn 4.12.0 on 12-18: every row as expected.
Vendored pnpm refuses a catalog entry (`vendor_lock_entry_unsupported`)
and writes nothing; a hosted pnpm undo leaves `trustLockfile: true` and
says so (`pnpm_trust_lockfile_left`, as the contract has it).
