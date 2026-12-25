# The undo of a `Pipfile.lock` pin, and its printed remedy run verbatim (entry 12-25 07Z)

The undo's reinstall advisory (`redirect_pypi_reinstall_required`,
`vendor_pypi_reinstall_required`) prints a Pipenv command built from the
lock's categories. These rows run that command as printed, with real
Pipenv, over the virtualenv that holds the patched build. `ROWS_HOME`
holds `sp-main` (the built binary); `PIPENV` is the binary
(`UV_TOOL_DIR=<dir> UV_TOOL_BIN_DIR=<dir>/bin uv tool install pipenv`);
the patch service is `../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six
1.16.0 six.py`. Pipenv's installs take the wheel from the stand-in with
`NO_PROXY=127.0.0.1,localhost` beside the proxy variables.

- `pipenv_warm.sh <label> <default|develop|named|both> <hosted|vendored>
  [rollback|revert|remove]`: six in `[packages]`, in `[dev-packages]`, in
  a named category (`[tests]`), or in both of the first two; idna and
  packaging beside it. A sync, the scan, a plain sync (it keeps the
  upstream build), the scan's own remedy (the patched build lands), the
  undo, a plain sync (it keeps the patched build), then the undo's remedy.
  Each step prints what the interpreter imports for six and whether idna
  and packaging are still installed. `REMEDY=clean` runs the advisory's
  second command (`pipenv --rm && pipenv sync …`) in both places.
- `nested.sh <label>`: the same pin in a project below the root of a
  checkout (`services/app`, six under `[dev-packages]`) beside a root
  `Pipfile.lock` without six. A bare hosted scan and a bare `rollback`
  from the root, plain, `--dry-run`, `--silent`, `--json` and `--json
  --dry-run`.

12-25 on 585a105 with Pipenv 2026.15.0, clean. In all eight rows (hosted
`rollback` for the four shapes, hosted `remove` with `REMEDY=clean`,
vendored `rollback`, `vendor --revert` and `remove`) the lock comes back
byte for byte, a plain sync keeps the patched six, the advisory names the
category that holds it (`pipenv sync`, `--dev`, `--categories "tests"`),
and the printed command leaves the upstream six with idna and packaging
installed. Below the root the advisory follows `services/app/Pipfile.lock`
(`--dev`), not the root's lock. `rollback --json` from above takes one
project directory, as the contract says (`manifest_not_found`, exit 1,
with `patched_projects_below` naming the command).
