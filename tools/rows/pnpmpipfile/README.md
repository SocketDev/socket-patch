# A `requirements.txt` beside a `pylock.toml` refused as Pipenv's (#3164)

`rows.sh <work-dir> <cli> <pnpm>`: four projects, each locked by its real
tool and committed, then `scan --mode hosted` and `--mode vendored` against
`../pypi/pyapi.py` (six 1.16.0), the tool's frozen install, `vex`, each
undo, and for pnpm an install that is not frozen.

- `ctl`, `pipfile`: a pnpm 12 Python project (`python: enabled: true` in
  `pnpm-workspace.yaml`, `requirements.txt`; pnpm writes `pylock.toml`,
  `created-by = "pnpm"`), without and with a `Pipfile`.
- `plainctl`, `plain`: `requirements.txt` and a `pylock.toml` from
  `uv export`, without and with a `Pipfile`.

`MODES`, `PROJECTS` and `PORT` narrow a run. `REMEDY=1` follows the
warning's remedy on the pnpm project (`uvx pipenv lock`, the scan again).
pnpm 12: `npm i pnpm@12` in a scratch directory, then
`node_modules/.bin/pnpm`.

01-01 23Z, 585a105, pnpm 12.31.0, uv 0.11.32, Pipenv 2027.0.6, Python 3.13:

| Project, hosted | Scan | Changed | Then |
|---|---|---|---|
| `ctl` | exit 0, `applied` | both files | frozen install 0, patched; vex `not_affected`; both undos 0, clean |
| `pipfile` | exit 0, `skipped` (`redirect_unconfirmed`), `redirect_pipenv_pylock_unsupported`, `rewrittenFiles: ["requirements.txt"]` | `requirements.txt` | frozen install 1 ("the project's Python requirements changed"); vex 2; both undos 1 (`patched_ref_unattributable`), the file left; an install that is not frozen: 0, patched, the lock repinned by pnpm |
| `plainctl` | exit 0, `applied` | both files | vex `not_affected`; both undos 1: a one-package lock has no sibling entry to copy registry fields from (the fixture's limit) |
| `plain` | as `pipfile` | `requirements.txt` | vex 2; both undos 1 (`patched_ref_unattributable`), the file left |

Vendored: `ctl` fails `pypi_lock_unsupported` (pnpm's lock is not one
vendored mode wires), `pipfile` and `plain` fail
`pypi_pipenv_pylock_unsupported`, all three exit 1 with nothing written;
`plainctl` vendors and undoes cleanly.

The remedy on Pipenv 2027.0.6: `pipenv lock` writes no `Pipfile.lock` and
replaces pnpm's lock with its own (`created-by = "pipenv"`); the scan again
skips, and the frozen install still fails (#3015 has the remedy).

With the fix stored beside the 23Z entry: `pipfile` writes nothing
(`rewrittenFiles: []`) and its frozen install exits 0; `plain` is as on
`main` (the issue's first open question).
