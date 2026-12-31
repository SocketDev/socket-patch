# A Poetry package pinned to a source (`source = "PyPI"`), #3150

All three take `<work> <cli> <tools/rows> <poetry version>
<vendored|hosted>`, run Poetry as `uvx poetry==<v>` on Python 3.12 and
start `../pypi/pyapi.py` over the real `six` 1.16.0 wheel. `SRC` is the
`source` key: `PyPI`, `pypi` (the docs' spelling; `poetry check` calls it
invalid, lock and install work), either with `-declared` (a
`[[tool.poetry.source]]` of that name), `none` (the control), or another
name (an explicit source on PyPI's index: the lock then records a
`[package.source]` and vendored mode refuses,
`pypi_poetry_source_already_exists`).

- `rows.sh` (`PORT`): the scan, `poetry install` of its commit in a fresh
  clone, `poetry check --lock`, `vex`, a bare `poetry lock` over it with
  `vendor --check`, the undo against the pre-scan lock.
- `add.sh` (`PORT`, `CMD`, default `add idna==3.7`; `CMD=lock`): the scan,
  then one command of the developer in the project itself; where the lock
  takes `six` from before and after, which copy is installed, `vex`,
  `vendor --check`.
- `after-relock.sh … <port of the rows.sh run>`: on the clone `rows.sh`
  left (the lock back on the registry): `vex`, a new environment, a
  second scan, the undo.

12-31 17Z on 585a105, Poetry 2.3.4, 2.4.3, 2.5.4: with the key, `poetry
add` and a bare `poetry lock` put the registry release back (and `add`
reinstalls it); without the key both keep the patch. Afterwards `vex`
attests nothing, `vendor --check` exits 1, a second scan wires it again.
