# Two projects on one package cache, hosted and vendored (#3091's controls; entry 12-25 11Z)

#3090's "Not run" list asked what a hosted or vendored patch does to the
machine's other projects through each tool's cache.

`two.sh <label> <uv|pip|poetry|pipenv> <hosted|vendored>`: projects A and
B require `six==1.16.0` and share `UV_CACHE_DIR`, `PIP_CACHE_DIR`,
`POETRY_CACHE_DIR` and `PIPENV_CACHE_DIR`. B is never scanned. Every check
is an install into a new environment, so only the lock and the cache
decide which build lands: B and A before the scan, A after it, B again
(and a forced reinstall for uv and pip), A after the undo, B again.
`ROWS_HOME` holds `sp-main`; `PIPENV` is the pipenv binary; the patch
service is `../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six 1.16.0
six.py`.

On 585a105 with uv 0.11.32, pip 26.3.1, Poetry 2.4.3 and Pipenv 2026.16.0,
both modes: A installs the patched build after the scan and the upstream
one after the undo; B installs the upstream build every time; each lock
comes back byte for byte. PDM with `install.cache` on is the one tool
that does not: `../pdmcache/README.md`.
