# A pip project's venv that the run does not read

The crawl reads `.venv` and `venv`, and an activated venv; with none of
those it reads the interpreter on `PATH`. A venv under another name
(`env/`, `.tox/py313/`), in a step that did not activate it, is not read
(#3041). The stale-record check knows such a venv (`environments_in_sync`,
#2583); the crawl, the hosted `vex` gate and the hosted stale-install
warning do not.

- `rows.sh <cli> <work-dir> [name ...]`: one `requirements.txt` project per
  venv location, PyPI's wheel installed there, `scan --mode hosted` (or
  `MODE=vendored`) against `../pypi/pyapi.py`, then `vex` with no reinstall.
  `<name>+active` sets `VIRTUAL_ENV`; `none` is a lock-only checkout.
  `TOOL=pip` uses `python3 -m venv` and the venv's pip; `REINSTALL=1` runs
  the tool's install from the rewritten file and `vex` again. `PKG`, `VER`,
  `WHEEL`, `WHEEL_URL` and `MEMBER` pick the release (default
  `itsdangerous` 2.2.0, which this sandbox's Python does not hold; `click`
  8.1.7 is one it holds at another version).
- `agentrow.sh <cli> <work-dir> [name ...]`: the same layouts with an agent
  record staged from the venv's file (`../stage.py`), while a stand-in
  interpreter on `PATH` holds the same release. The stand-in is a `python3`
  that answers the site query with one directory outside any venv, so no
  run writes the machine's Python. `NOSYS=1` leaves that directory empty.

On 585a105: hosted `.venv`, `venv` and `env+active` omit the package
(`not_applied`, exit 1); `env` and `.tox/py313` exit 0 and write
`not_affected`, and the scan prints no stale-install warning there. pip
26.3 keeps the registry's copy on the reinstall (#2302); `uv pip install`
replaces it. Vendored attests in every row and warns only where the venv
is read. Agent: in the `env` row `apply` patches the interpreter's copy,
exits 0, `apply --check` passes and `vex` attests, while the venv's copy is
the registry's; with `NOSYS=1` it says "not installed on this host", exit 0.

The red test is in `entries/refactor/20261222T030930Z.patch`: one test in
the CLI's `tests/e2e_vex_lockfile/pip.rs`.
