# A Pipenv 2027 project whose manifest gives the patched package a source (entry 12-31 23Z)

In the `pyproject.toml` shape (`../pipenvpyproject/`), a `path` for a
dependency lives in `[tool.pipenv.overrides.<group>]` and a URL in the
dependency line (`idna @ https://…`). `pipenv install <path>` wants PEP
508 there, so the `path` row writes the table by hand and locks.

- `rows.sh <new work> <cli> <port> <hosted|vendored> <path|url|control>
  <idna 3.6 wheel>` with `../pypi/pyapi.py <port> <log> <idna wheel> idna
  3.6 idna/core.py` running: the scan, a fresh clone's `sync`, `install
  --deploy` and `verify`, `vex`, the undo.

12-31 23Z on 585a105, Pipenv 2027.0.0: with a `path` or a URL of the
project's own, hosted mode skips (exit 0, `redirect_unconfirmed`, "no
pylock.toml archive entry for idna@3.6") and vendored mode fails (exit 1,
`pypi_pyproject_only`, "no lockfile or requirements.txt to wire; use agent
mode"). Nothing is written, a fresh clone installs the project's own
wheel, `vex` has nothing to attest. The vendored sentence is the
version-less pylock entry of #2329. The control pins and installs.
