# An undo after the project's environment changed

The manifest records no environment. `rollback` and `remove` crawl the
one environment the tool would use now, and before they drop a record they
check only the global scope (`patched_in_other_scope`). After a switch the
run finds the release unpatched, drops the record and both blobs, and the
environment that was patched stays patched (#2997 for Poetry's `poetry env
use`).

- `rows.sh <work-dir> <cli>`: PDM with an in-project venv and a named one
  (`pdm use --venv`, both directions, `rollback` and `remove`), uv
  (`./.venv` patched, the undo under `UV_PROJECT_ENVIRONMENT`), a plain
  project (`./.venv` patched, the undo with another venv activated), and
  the reverse of the last (an activated venv outside the project, the undo
  with nothing activated: the run says it found no copy). Each row prints
  the command's output, then which copy is patched and how many records
  and blobs are left.

12-19 23Z: every row but the last drops the record with "(already
original)", exit 0, no warning: a comment on #2997.
