# A vendored package moves to another release that has its own patch

#2984's rule (npm: the old vendored entry can never be retired) through the
other vendored backends, with the real tools (entry 12-19 07Z). Set
`ROWS_HOME` to a work directory that holds `sp-main` (the built CLI).

- `moverow.sh <label> <port>`: one npm-family project, picked by the label
  (`npm*`, `pnpm*`, `yarn1*`, `berry*`, `bun*`, `bunb*` for a binary
  `bun.lockb`, `vlt*`). It declares `minimist` 1.2.5, the tool locks it,
  `../hapi.py` serves a patch for 1.2.5 and for 1.2.8. Then: a vendored
  scan, the tool's own add of 1.2.8, a frozen install in a fresh copy,
  `vendor --check`, `scan --mode vendored --prune` twice with the check
  after each, and `remove`, `rollback` and `vendor --revert` each from a
  copy. After every step it prints the ledger's entries, the uuid
  directories on disk and the uuids the lock files name.
  `TO=1.2.6 PATCHED=minimist@1.2.5` is the control (the new release has no
  patch). `PNPM=<bin>` picks a pnpm release (`npm i pnpm@<v>`), `YARN_BERRY`
  a `yarn.js`, `VLT_JS` a `vlt.js`.
- `pymove.sh <po|pd|uv|rq> <port>`: the same for Poetry, PDM
  (`uvx pdm==2.29.7`), uv and a `requirements.txt`, `idna` 3.6 to 3.7.
  `../pypi/pyapi.py` serves one wheel, so it is restarted for 3.7 under a
  second uuid before the prune. `NOPATCH=1` is the control.

Copy a project with `tar --exclude=./node_modules`: a bare
`--exclude=node_modules` also drops the `node_modules` directory inside a
vlt artifact under `.socket/vendor/`, and the copy then fails the check.

12-19 07Z, `main` 585a105: npm 10.9.9 and Bun 1.4.4 with a text lock keep
the old entry for good (`vendor --check` exits 1, the prune and each undo
of the old purl change nothing). Bun with `bun.lockb`, pnpm 8.15.9, 9.15.9
and 10.28.0, Yarn 1.22.22, vlt 1.10.1, Poetry 2.4.3 and a
`requirements.txt` retire it. PDM keeps it even when the new release has
no patch (#2759). Yarn 4.9.2 and uv 0.11.32 stay on the vendored release
(#2758). From the stuck state, `vendor --revert`, then `remove <old purl>`,
then the scan ends with a green check.
