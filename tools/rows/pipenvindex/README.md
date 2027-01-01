# pipenvindex: the patched package comes from a second index (#3133's comment; entry 01-01 15Z)

Pipenv 2027.0.4 records the index of `pipenv install --index <url> <pkg>`
in a `pyproject.toml` project: a `[[tool.pipenv.source]]` and
`[tool.pipenv.overrides.<group>] <pkg> = {index = "<name>"}`. The pylock
entry then has `index = "<url>/"` and the index's own wheel URL.

`[INTERNAL=1] [PV=<release>] rows.sh <new work dir> <cli> <port>
<hosted|vendored> <cmd|hand|pipfile> <six wheel> <index port>`, with
`../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running.
The script serves a static PEP 503 tree on `<index port>` and stops it by
pid. `INTERNAL=1` makes the index's wheel its own build (`INTERNAL_BUILD =
True` in `six.py`), so a venv says whose build it holds. `cmd` is the
command on 2027.0.4 and later, `hand` the same tables written by hand (any
2027 release), `pipfile` the control (`six = {version = "==1.16.0", index
= "local"}`).

Two things about the fixture:

- In a `pipenv new --app` project that names no source, `pipenv install
  --index <url> <pkg>` makes `<url>` the only source, and the lock of every
  other package fails. The rows write PyPI as a source first.
- An override's table is named after the dependency's group (`app` in a
  new project), not `packages`: "Missing dependency for Pipenv override".

On 585a105 (01-01 15Z), `INTERNAL=1`:

- `cmd`, hosted, 2027.0.5 (and `hand` on 2027.0.3): the scan pins (the
  entry loses `index`); `sync`, `install --deploy`, `verify` and `vex` are
  right. `rollback` exits 0 and writes PyPI's entry (`index =
  "https://pypi.org/simple/"`, PyPI's file URLs); a fresh clone then
  installs PyPI's build and `pipenv verify` passes. `pipenv lock` puts the
  index back.
- `pipfile`, hosted: `rollback` exits 1, `hosted_restore_refused`
  ("Pipfile.lock installs six from index "local", not PyPI"), nothing
  written. That is `pipenv_index_is_pypi` in
  `patch/redirect/upstream/pypi.rs`; the pylock restore has no such
  question.
- `cmd`, vendored: `vendor --revert` is byte-exact and a fresh clone
  installs the index's build.

Not run: `remove`; every package on the second index.
