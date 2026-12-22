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

- `pyver.sh <cli> <work-dir> <requires-python> [order ...]`: the same with
  a venv per Python version (`pdm venv create <version>`), made while the
  project said `>=3.9`; the project then raises `requires-python` to the
  given specifier and loses its saved interpreter. An order is the Python
  versions in creation order (`3.13,3.11`). Needs the interpreters
  (`python3.11` to `python3.13` are here; `uv python install 3.14`).

On 585a105 (12-22 15Z), `>=3.12` with `3.13,3.11`, `3.12,3.11` and
`3.14,3.11`, and `>=3.13` with `3.13,3.12` and `3.14,3.12`: `apply`
patches the venv made last, whose Python the project no longer allows;
`apply --check` passes and `vex` attests; `pdm run` uses the other venv
and loads the registry's file. In `3.14,3.12` the listing gives the 3.12
venv first and PDM passes it over. The control `3.11,3.13` is right. The
red test for it is in `entries/refactor/20261222T152332Z.patch` (a comment on #3047).


- `saved.sh <cli> <work-dir> <requires-python> [order ...]`: the rows of
  `pyver.sh` with the saved interpreter kept: `.pdm-python` names the venv
  made last, `requires-python` is raised in `pyproject.toml` alone, and no
  PDM command runs before `apply`, `apply --check` and `vex`.

On 585a105 (12-22 17Z), `>=3.12`: with `3.13,3.11` (saved 3.11) `apply`
patches the 3.11 venv, `apply --check` passes and `vex` attests; PDM then
says the saved interpreter does not match, reuses the 3.13 venv (the
registry's file) and saves it, and `apply --check` exits 1. `3.11,3.13` is
right. With `3.11` alone PDM makes a new, empty venv. The red test is in
`entries/refactor/20261222T171113Z.pdm.patch` (a comment on #3047).
