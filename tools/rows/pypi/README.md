# Rows on a PyPI release the registry spells unlike the locks

certifi `2015.04.28` is published with a leading zero: the wheel's file
name and `METADATA` carry it, and so does the patch record. Poetry, PDM
and uv write `2015.4.28` into their locks (#2972; Pipenv: #2971).

- `pyapi.py <port> <log> <wheel> <name> <record-version> <member>`: a
  patch API for one real wheel on one loopback origin (batch, by-package,
  package, view, organizations, and the patched wheel at its granted URL).
  The patched wheel is the registry's with a line appended to `<member>`
  and its `RECORD` line rewritten. It serves no blob, so agent mode fails
  the download. `PYAPI_ANY=1` answers any PEP 440 spelling of the release
  with the record's purl (a lock-only checkout asks for the lock's).
  `PYAPI_UUID=<uuid>` serves the patch under another uuid: restarted with
  it and another `PYAPI_MARKER`, the stand-in holds a newer patch.
  `PYAPI_REF=1` (or `PYAPI_REF_FILE=<path>`, read on every request) states
  the wheel's `METADATA` header block in the grant (`pypiWheelMetadata`):
  rows in `../refmeta/`. A wheel that lists `RECORD` before the member works.
- `rows.sh <work-dir> <cli>`: builds five projects with the real tools
  (Poetry, PDM, uv, a `pylock.toml` from `uv export`, a `requirements.txt`
  pinning `certifi==2015.4.28`), installs each, and runs `scan --mode
  hosted` and `--mode vendored` on a fresh copy of each; then, over the
  vendored uv project, `uv sync --locked`, `vex` and the three undos.
  `RECORD=2015.4.28` spells the record as the locks do while the wheel
  keeps the registry's file name.

To see that a tool installs a pin under its own spelling, respell the
lock's version line to the record's for the scan and put it back after
(entry 12-18 19Z).
