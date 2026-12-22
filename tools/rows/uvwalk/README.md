# What the uv workspace walk meets on the way up

`rows.sh <cli> <work-dir> [row ...]`: an agent record in a uv workspace
member, the git checkout at the workspace root (see `../uvabove/` for a
checkout at the member), real uv. Rows: `plain` (the control), `badmid`
(a `pyproject.toml` that is not TOML between the root and the member),
`relenv` and `relenv+left` (`UV_PROJECT_ENVIRONMENT=.venv-ci` for both
tools, without and with a `.venv` left from before), `solo-relenv` and
`solo-relenv+left` (the same in a standalone project). Per row: `apply
--offline`, which copy changed, what `uv run` in the member loads,
`apply --check`, `vex`.

12-22 11Z, uv 0.11.32, on 585a105: clean. Under `badmid` uv refuses to run
in the member ("unclosed table"), so no env of its own exists there; the
walk passes the file and the root's env is patched. A relative
`UV_PROJECT_ENVIRONMENT` is taken against the workspace root or the
project by both tools, and a leftover `.venv` is neither read nor loaded.
