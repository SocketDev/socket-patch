# `uv audit` over a pin, with a stand-in for OSV (entry 01-01 01Z)

The 12-28 entries could not run `uv audit`: `api.osv.dev` is refused
here. `uv audit --service-url <url>` takes another endpoint, so `osv.py`
stands in for it.

- `osv.py <port> <log> [<name>==<version> ...]`: `/v1/querybatch`,
  `/v1/query` and `/v1/vulns/<id>` on loopback. A listed release gets one
  made-up advisory (`OSV-TEST-<NAME>`), anything else none. Every request
  is a JSON line in `<log>`; create the file before the rows start.
- `[UVV=0.14.0] rows.sh <new work> <cli> <patch api port> <osv port>
  <hosted|vendored|control>`, with `../pypi/pyapi.py <port> <log> <idna
  3.6 wheel> idna 3.6 idna/core.py` running and the OSV log at
  `<work's parent>/osv-<osv port>.log` (or `OSVLOG`). A uv project with
  idna 3.6 and six 1.16.0; `uv audit --locked` and `--frozen` in a fresh
  clone before the scan, after it and after the undo: the exit, the
  summary, what the audit asked. `control` is the user's own URL source.
  Run the rows one at a time: they share the log.

01-01 01Z on 585a105, uv 0.11.32 and 0.14.0, hosted and vendored:

- With `idna==3.6` listed: exit 1 and "idna 3.6 has 1 known
  vulnerability" before the scan, after it and after the undo; the audit
  asks for `idna 3.6` and `six 1.16.0` each time. The control too
  (0.11.32).
- With nothing listed (0.14.0): exit 0 in all three states.

uv keeps `version` beside a `url` or `path` source, so its audit still
names a pinned release (Pipenv's does not: #3154).

Not run: uv's check of a project's status on the index ("no adverse
project statuses") against a package that has one; `--script`; a
workspace.
