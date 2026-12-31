# A Pipenv project kept in `pyproject.toml` (Pipenv 2027.0.0; #3151, #2329's comment; entry 12-31 19Z)

Pipenv 2027.0.0 (12-31 19:04Z) can keep a project in `pyproject.toml` and
`pylock.toml` alone: `pipenv new --app`, and `pipenv migrate`, which
renames `Pipfile` and `Pipfile.lock` to `*.bak`. With a `Pipfile` beside
`pyproject.toml` it still uses the `Pipfile`. Read a release's diff first
(`../pipenvafter/README.md`).

All take `<work> <cli> <port> …` with `../pypi/pyapi.py <port> <log> <six
wheel> six 1.16.0 six.py` running (`agent.sh` takes `<work> <cli>
<tools/rows>` and needs no API); `PV` is the Pipenv release.

- `rows.sh … <hosted|vendored> <new|mig>` (in-project `.venv`): the scan,
  `pipenv sync`, `install --deploy` and `verify` in fresh clones, `vex`,
  then `install certifi`, `lock`, `update idna`, and the undo.
- `usepylock.sh … <hosted|vendored>`: the control, a `Pipfile` with
  `use_pylock = true`, then `pipenv install certifi`.
- `migrate.sh … <hosted|vendored>`: a `Pipfile` project already pinned,
  then `pipenv migrate`; `vex`, `list` or `vendor --check`, a second scan,
  the undo, and the way out (`pipenv lock`, then the scan).
- `agent.sh` (`ROWS`, `INPROJECT=1`): `pipfile`, `pyproject`, `migrated`,
  each with a `HOME` of its own and the virtualenv in Pipenv's default
  place; `apply --offline`, what `pipenv run python` imports, the check,
  `vex`.
- `hostedvex.sh … <shape>:<mode> …` (`INPROJECT=1`): the scan's
  stale-install warning and `vex` before any reinstall.

12-31 19Z on 585a105:

- The scan's own commit is right in both modes: fresh installs hold the
  patched six, `pipenv verify` passes, `vex` attests, `vendor --revert`
  is byte-exact (the hosted undo leaves #3035's two lines).
- `pipenv install <other>` and `pipenv update <other>` write six's entry
  again without `version`; `pipenv migrate` of a pinned project does the
  same. Then every command refuses, in both modes, while the patched six
  stays installed: #2329's comment.
- With the virtualenv in Pipenv's default place the project is not read
  as Pipenv's (no `Pipfile`, no `Pipfile.lock`): no stale-install
  warning, hosted `vex` attests `not_affected` over the unpatched copy,
  agent `apply` exits 0 with "not installed". With `INPROJECT=1` all
  three are right: #3151.
- A `Pipfile` project on 2027.0.0 gives the lines of 2026.20.3
  (`../pipenvafter/rows.sh`, both modes).
