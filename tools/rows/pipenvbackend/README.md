# pipenvbackend: a lock written by each of Pipenv's resolver backends (entry 01-01 21Z)

Pipenv 2027 has three resolver backends: `pip`, `pure-python` and `uv`
(`PIPENV_RESOLVER`, `--backend`, or `[pipenv] resolver_backend` in the
`Pipfile`). A release's diff under `pipenv/resolver/backends/` changes
only the locks made with that backend, so read which one before building
a row. The standing rows (`../pipenvafter/`, `../pipenvretain/`, …) take
the backend from the environment: export `PIPENV_RESOLVER` to run them on
another one.

The `Pipfile.lock` entry of `urllib3[socks]==1.26.18` by backend
(2027.0.5 and 2027.0.6, the same):

| backend | keys |
|---|---|
| unset | `extras`, `hashes`, `index`, `markers`, `version` |
| `pip` | `extras`, `hashes`, `markers`, `version` |
| `pure-python` | `extras`, `hashes`, `index`, `markers`, `version` |
| `uv` | `extras`, `hashes`, `version` |

A `pylock.toml` (`pipenv new --app`) carries `index` under every backend;
`uv` leaves the Requires-Python part out of `marker`.

`BE=pip|pure-python|uv MODE=hosted|vendored PV=<release>
[SHAPE=extras|plain|union] [HOW=env|pipfile] rows.sh <work> <cli> <port>`
with `../pypi/pyapi.py <port> <log> <urllib3 1.26.18 wheel> urllib3
1.26.18 urllib3/__init__.py` running: the lock, the scan, a clone's
`pipenv sync` (is urllib3 the patched copy, is PySocks there), `install
--deploy`, `verify`, `vex`, then each undo on a copy (is the lock the
original byte for byte, what a new venv holds). `union` is
`urllib3[brotli]` beside selenium 4.9.0, which asks for `urllib3[socks]`:
the shape 2027.0.6's extras change is about. No `rm -rf`: each run makes
directories of its own.

01-01 21Z on 585a105, Pipenv 2027.0.5 and 2027.0.6:

- `extras`, three backends, both modes, both releases (12 runs): the
  scan pins (`file` hosted, `path` vendored), `extras` is kept, a clone
  installs the patched urllib3 and PySocks, `verify` exits 0, `vex` says
  `not_affected`, every undo gives the original lock back and a new venv
  holds upstream. The two releases are equal line for line.
- `install --deploy` exits 1 in every row, the `pip` control too:
  "Cannot deploy: urllib3 has a different locked source." That is #3152,
  here with a `Pipfile` entry that is a table with `version` and `extras`
  (its "Not run" line).
- `union` (`pure-python` hosted and vendored, `uv` vendored on 2027.0.6;
  `pure-python` hosted on 2027.0.5): the same. Both releases write
  `extras = ["brotli"]` for this project.
- `HOW=pipfile` with `uv`, both modes: the same as the `env` rows.
