# The disk hosted scan beside the in-memory engine

`scan --mode hosted` and the in-memory engine (`hosted-bundle`, the engine
the Node addon embeds) over the same files, against one stand-in for the
patch service. Set `ROWS_HOME` to a work directory that holds `sp-main`
(the built binary), or set `SP_BIN`.

- `wapi.py <port> <workdir> <name@version>...`: the patch service for any
  npm package. `HAPI_SEED=1` a newer patch, `HAPI_NOROUTE=1` no registry
  address, `HAPI_NOPKGJSON=1` no `npmPackageJson`, `HAPI_WITHDRAWN="<spec>"`
  that patch out of the search results and its uuid `withdrawn`. A uuid it
  does not know answers `not_found`.
- `srv.sh <port> <mode> <file of specs>`: restart it on the same address in
  one of six modes (the header lists them).
- `par.py <label> <project> <port> [--keep <dir>] [-- scan flags]`: one
  paired run. It compares the files each engine writes byte for byte, the
  deleted files, the warning codes and the pinned purls.
- `mkvar.py <project> <out>`: 59 variants of a pnpm project (pnpm pins,
  `engines`, workspace-file settings, CRLF, BOM, no final newline).
- `mx.sh <variants> <port>`: `par.py` over each.

A state row is two runs: `par.py … --keep <dir>` under one server mode,
then `par.py` over `<dir>` under another. The project of entry 12-17 09Z is
a workspace with two members, two peer variants of one release, an `npm:`
alias, a `catalog:` entry, a tarball URL, a `file:` directory and an
optional platform package, locked by pnpm 12.29.0 (9.0, and 13.0 with
`lockfile: {format: v13}`) and pnpm 13.0.0-alpha.0.

Patching every package of that project keeps it on `trustLockfile` (a
catalog entry, an alias and an optional peer each block the registry
route). `ms`, `has-flag`, `supports-color` and `chalk` take the route.
