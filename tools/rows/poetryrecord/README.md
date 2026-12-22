# Poetry's `env use` record against a raised `requires-python`

`poetry env use` records the Python minor for a project in `envs.toml`
under `virtualenvs.path`, and agent mode reads the recorded env alone
(with no record, every env of the project).

- `rows.sh <cli> <work-dir> <requires-python> [order ...]`: a venv per
  Python version in the row's order while the project says `>=3.9`; the
  record names the last. `requires-python` is then raised in
  `pyproject.toml` alone. Per order: `apply --offline`, each copy's state,
  `apply --check`, `vex`, then what `poetry run` loads and the record.
  Poetry through `uvx` (`POETRY=<spec>` picks a release).

On 585a105 (12-22 17Z), Poetry 2.4.3, `>=3.12` with `3.13,3.11`,
`3.11,3.13` and `3.11`: a record whose Python the project dropped stays,
and Poetry refuses to run ("Current Python version (3.11.18) is not
allowed by the project (>=3.12). Please change python executable via the
"env use" command."). It never moves to another env by itself, so the env
agent mode patches is the one Poetry names. Clean. PDM differs: #3047.
