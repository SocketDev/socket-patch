# The vlt workspace table on the newest vlt (L1673; entry 12-31 15Z)

`vlt_dialects_list_what_vlt_lists` (core `utils/workspace_globs.rs`) holds
28 pattern sets "probed on vlt 1.2.0 and 1.3.8"; the 12-04 entry ran 578
sets on 1.2.0, 1.3.8 and 1.9.0 (L204). No entry had asked 1.10.0 or 1.10.1,
the release that changed three other rows (#2980's comments, #3143, #3149).

    npm i --no-save --ignore-scripts --prefix <dir>/v<version> vlt@<version>
    table.py <work dir> <abs path of vlt.js> [<abs path of vlt.js> ...]

Per row: a tree `packages/{a,b,ab,c,.h}` and `.gh/x`, each a package,
`vlt.json` with the row's `workspaces`, `vlt install`, then
`vlt query ':workspace' --view=json` and each `to.location`. Prints the
answer of each release beside the table's two columns; exit 1 when a
release differs from `D::VLT`.

On 12-31, vlt 1.3.8, 1.9.0 and 1.10.1 (Node 22): 28 of 28 as `D::VLT`, each.

- The path of `vlt.js` must be absolute: the script runs it from the project.
- The registry goes under `"config"` in `vlt.json`. At the top level 1.3.8
  answers `Missing registry configuration`, while 1.9.0 and 1.10.1 run on
  their built-in default (no package is fetched here).
- `vlt query ':workspace'` is in that test's doc comment only; no command
  prints it (the "as printed" line carried through the earlier entries).
