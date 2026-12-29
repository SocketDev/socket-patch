# Path patterns of `rollback <path>` and agent-mode `scan [PATHS]`

Rows over a real npm workspace, for #2336. 12-29 19Z, 585a105, npm 10.9.9.

    mkdir -p w/packages/a w/packages/b        root: "left-pad": "1.2.0", workspaces packages/*; a and b: "left-pad": "1.3.0"
    (cd w && npm install)                     three copies: node_modules/, packages/a/node_modules/, packages/b/node_modules/
    cp -a w w0                                the unpatched snapshot (no .socket)
    python3 ../stage.py w <uuid>=pkg:npm/left-pad@1.3.0=package/index.js=packages/a/node_modules/left-pad/index.js='\n// patched 1.3.0\n' \
                          <uuid>=pkg:npm/left-pad@1.2.0=package/index.js=node_modules/left-pad/index.js='\n// patched 1.2.0\n'
    (cd w && socket-patch apply --offline); cp -a w w.patched

- `row.sh <cli> w.patched <label> [RUNDIR=<dir>] -- rollback …`: runs in a copy and prints the exit, both streams, which copies still hold "patched", the records and the blob count.
- `scanrow.sh <cli> w0 <label> <port> [args]`: `scan --mode agent --yes` in a copy against `../cap/hapi_agent.py <port> <log> left-pad@1.3.0`. `ABS` in an argument is the copy's absolute path. `../hapi.py` serves no blob, so an agent scan against it fails its download: use the `cap/` copy.
- `globalrow.sh <cli> <snapshot> <label> <port> scan|rollback [args]`: a snapshot holding `prefix/` (`npm install -g --prefix <snapshot>/prefix left-pad@1.3.0`) and an empty `proj/`; runs from `proj/`. Its last line compares the global copy with the snapshot, so a rollback row over a patched snapshot reads "changed from the snapshot" when the copy was restored. A rollback of a scanned record needs the API (the scan keeps no before-blob): no `--offline`.

| Pattern | `--cwd` | 585a105 | With the fix built for #2336 |
|---|---|---|---|
| `packages/a`, `packages/a/**`, `./node_modules`, `node_modules/**` | default | selects | selects |
| `"$PWD/packages/a"`, `"$PWD/**"`, `/**` | default, `ws`, `../ws`, `..` | **nothing** (scan exit 0, rollback exit 1) | selects |
| `"$PWD/packages/a"` | absolute | selects | selects |
| `.` (scan), `./.` (rollback) | any | **nothing** | everything under `--cwd` |
| `rollback .` | any | identifier error, hint `./.` | the same; the hint now works |
| absolute, into a store named by an absolute `--global-prefix` or by `npm root -g` | any | selects | selects |
| absolute, into a store named by a relative `--global-prefix` | default | **nothing** | selects |
| relative (`../prefix/**`), same store | default | nothing (the contract's rule) | nothing |
| `"$PWD/packages/a"` from a shell inside a symlinked directory | default | nothing | **nothing**; `"$(pwd -P)/packages/a"` selects |

Lessons:
- **Search the open issues by the rule's own words before running.** The entries had no hit for "path target" or `is_path_shaped`; the issue (#2336) says "scoped to an absolute path". List the open `arch-audit` titles once (four pages) into a file and grep that for the flag, the file name and the symptom.
- **An issue's "Not checked" line is a lead, and so is its planned fix.** The `--global` row showed that joining a relative copy to `--cwd` would not fix a relative `--global-prefix` or a relative `--cwd` that is not `.`.
- **A row driver that compares with a snapshot must say which snapshot.** The first rollback rows over the patched snapshot printed "PATCHED" for a restored copy.
