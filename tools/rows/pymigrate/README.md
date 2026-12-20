# A Python project that changes tool while a patch is in place

`../yupgrade/flavor.sh` for PyPI. `flavor.sh <first> <second> <port>`
patches `idna==3.6` under the first tool (`po` Poetry, `pd` PDM as
`uvx pdm==2.29.7`, `uv`, `rq` a `requirements.txt`), moves the project to
the second (the first lock deleted, the second tool's lock written; `rq uv`
moves with `uv add -r requirements.txt`), then runs the check and `vex`, the
undo from a copy, a second scan, the undo twice and the second tool's locked
install in a fresh copy. It starts its own `../pypi/pyapi.py` on the port.
`MODE=hosted` runs the hosted scan, `KEEP=1` leaves the first lock in place,
`UNDO="vendor --revert --yes"` or `UNDO="remove pkg:pypi/idna@3.6 --yes"`
picks the undo, `SCAN2=0` skips the second scan, `TAG=-x` names the work
directory. `ROWS_HOME` holds `sp-main` (the built CLI).

`remedy.sh <stuck dir> <port>` takes a directory `flavor.sh` left
(`$ROWS_HOME/pymigrate/vendored-po-to-uv`) and tries, each from a copy:
`repair`, the prune, a hosted takeover, `vendor`, the deleted lock put back,
the stale record deleted from `state.json`, and with `NEWER=1` a newer patch.

    ROWS_HOME=<dir> ./flavor.sh po uv 18701
    MODE=hosted ROWS_HOME=<dir> ./flavor.sh uv po 18706
    NEWER=1 ROWS_HOME=<dir> ./remedy.sh <dir>/pymigrate/vendored-po-to-uv 18705

A hosted row's `pyproject.toml` names the row's port: a later stand-in on
another port is "a host this run was not given", and the line then reads as
no pin at all.

12-20 23Z (#3019, vendored): `po uv`, `pd uv`, `uv po`, `uv pd`, `po pd` and
`rq uv` end with every undo failing `cannot read <first lock>`, before and
after the second scan; a newer patch and a hosted takeover fail on the same
read. `po po` and `uv uv` are the controls. `KEEP=1 rq uv`: the undo keeps
the artifact and names `pyproject.toml` (right).
(#3020, hosted): `uv po` and `uv pd` leave the `[tool.uv.sources]` line; the
rescan pins the new lock, `rollback` exits 0 over the line, then `list`,
`rollback` and `remove` exit 1 again. `KEEP=1 uv po`, `uv uv`, `po uv`,
`rq uv` (both ways): clean.
