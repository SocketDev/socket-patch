# Yarn 1 `autoclean`: an install that deletes a file the patch lists (#2277's comment, entry 12-28 11Z)

`rows.sh <dir> <cli> <agent|hosted|vendored>`: a Yarn 1 project on
`minimist@1.2.5` with the `.yarnclean` that `yarn autoclean --init` writes.
Every `yarn install` then deletes what its patterns match from
`node_modules`, by base name at any depth (`test`, `tests`, `docs`, `doc`,
`example`, `assets`, `images`, `*.md` and more). The patch changes
`index.js` and `test/proto.js`, the two code files the published 1.2.6
changed. `CLEAN=<text>` gives another list (`CLEAN='nothing-matches\n'` is
the control), `PKG`, `KEPT` and `GONE` another release and files.

- `agent`: a two-file record staged from the registry tarball, then
  `apply --offline`, `apply --check`, `vex`, `apply --offline --force`, the
  checks again, `rollback`, `remove`.
- `hosted`, `vendored`: the scan against `../hapi.py` (`=index.js+test/proto.js`
  makes both files patched files of the record), `yarn install`, what is
  installed, `vex`, `vendor --check`, a clean frozen install, `vex`, a
  second scan, `rollback`.

On 585a105, Yarn 1.22.22:

- agent: `apply` exits 1 (`package/test/proto.js - File not found`) and
  writes nothing; `apply --check` and `vex` name `socket-patch apply` as
  the way out. With `--force`, `index.js` is patched, `apply --check` and
  `vex` exit 1 (`file_not_found`), `rollback` and `remove` exit 1.
- hosted: the install holds the patched `index.js`; `vex` omits the patch
  (`file_not_found`) and exits 1, after a clean frozen install too.
- vendored: the same install; `vex` attests and warns
  `vendored_tree_out_of_sync` ("re-run your package manager's install") on
  every run; `vendor --check` verifies.
- the control (hosted): both files patched, `vex` attests, exit 0, and the
  second scan changes no file.
