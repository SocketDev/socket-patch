# Several PDM venvs for one project, and no saved interpreter

With `venv.in_project false` PDM keeps a project's venvs under
`venv.location`. With no `.pdm-python` (or `PDM_IGNORE_SAVED_PYTHON`) PDM
reuses the first one its listing of that directory gives whose Python
satisfies `requires-python`; agent mode takes the most recently created
(#3047).

- `rows.sh <cli> <work-dir> [order ...]`: PDM 2.29.7 through `uvx`. An
  order is the venv names in creation order (`a,b,c`). Per order: the
  release installed into each venv, `.pdm-python` removed, `apply
  --offline`, which copy changed, `apply --check`, `vex`, and only then the
  venv `pdm run` uses (PDM saves its pick on its first command) and
  `apply --check` again. `DIR=<name>` uses one project path for every
  order: the listing order depends on the names alone (hash order on
  ext4), so the same path with two creation orders must give a row where
  PDM's pick is not the newest.

On 585a105, `DIR=proj`, orders `a,b,c`, `c,b,a`, `b,c,a`: the listing is
`b, c, a`; PDM uses `b` in every row; `apply` patches the venv created last
(`c`, `a`, `a`), exits 0, `apply --check` passes and `vex` attests. After
PDM ran, `apply --check` exits 1; with `PDM_IGNORE_SAVED_PYTHON=1` for
both it stays 0. Seven rows with a path of their own each agreed by the
chance of their names. A tmpfs lists newest first, so PDM would take the
newest there (not run with PDM); no xfs or btrfs here.

The red test is in `entries/refactor/20261222T091740Z.pdm.patch`.
