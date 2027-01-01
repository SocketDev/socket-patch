# dockerlayers: the usual dependency layer of more tools after a scan

Rows for #2489's comment of 01-01 (L1705, L1706). A layer is the files its
`COPY` names, alone in an empty directory, then its `RUN`; then the same
with the other files the scan wrote copied first. Cargo: `../cargochef/`.

- `py.sh <work-dir> <cli> <port> <six wheel>`: Poetry (on `PATH`), PDM
  (`PDMV`, default 2.29.7) and Pipenv (`PEV`, default 2027.0.1) through
  `uvx`, `six` 1.16.0, `scan --mode vendored` against `../pypi/pyapi.py`
  started by the caller (`pyapi.py <port> <log> <wheel> six 1.16.0 six.py`).
  Layers: `poetry install --no-root`, `pdm sync --prod --no-self`,
  `pipenv sync` (the project's own virtualenv, never `--system`).
- `yarn1.sh <new-work-dir> <cli> <vendored|hosted>`: Yarn classic,
  `left-pad` 1.3.0 against `../hapi.py`, `yarn install --frozen-lockfile`
  on a cache of its own.

01-01 03Z, `main` 585a105: each vendored layer fails on the missing file
under `.socket/vendor` (Poetry, PDM, Pipenv: exit 1; Yarn 1.22.22: exit 1)
and installs the patched copy once `.socket/vendor` is copied. The hosted
Yarn layer passes with the pair alone.
