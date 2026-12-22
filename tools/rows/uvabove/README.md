# A uv workspace member that is its own git checkout

uv syncs every workspace member into the workspace root's `.venv`, and
agent mode reads that env for a member (#2308). When the member is a
checkout of its own (a submodule, or a repository cloned into a `members`
directory), the workspace root is above the repository root, the walk in
`utils/uv_workspace.rs` stops (`Walk::Beyond`), and the crawler takes
"not a member" (#3046).

- `rows.sh <cli> <work-dir> [row ...]`: one tree per row, real uv. A row is
  `<git>[+own][+sys]`: `outer` (the checkout is the workspace root, the
  control), `member` (`git init` in the member), `submodule` (a real
  `git submodule add`), `none`, and `unrelated` (a standalone uv project
  below a `pyproject.toml` that declares no workspace: the layout a fix
  must keep working). `+own` leaves a `.venv` with the release beside the
  member; `+sys` puts the release into a stand-in interpreter on `PATH`
  (a `python3` that answers the site query with a directory of the row's
  own, so no run writes this machine's Python). Then `apply --offline`,
  which copy changed, what `uv run` in the member loads, `apply --check`,
  `vex`.

On 585a105: every `member` and `submodule` row patches the leftover `.venv`
or the interpreter's copy, exits 0, passes `apply --check` and attests,
while `uv run` loads the workspace `.venv`, unpatched. With neither copy
`apply` exits 1 ("matched no installed package"). `vendor --offline
--dry-run` there refuses ("may be a member of a uv workspace rooted above
the repository"). The controls are right.

The red tests are in `entries/refactor/20261222T091740Z.patch`.

## A `pyproject.toml` with only tool configuration between root and member

By hand (the comment of 12-22 on #2516): `ws/pyproject.toml` with
`members = ["mid/*"]`, `ws/mid/pyproject.toml` holding `[tool.ruff]` alone,
`ws/mid/app`. uv 0.4.30, 0.8.24 and 0.11.32 take `mid/app` for a member
from the root and for a project of its own from `mid/app` ("`pyproject.toml`
does not contain a `project` table", its own `.venv`). The walk goes past
that file and answers "a member of `ws`": `apply` patches `ws/.venv`, and
`uv run` in `mid/app` loads the registry's file.

## uv settings above the repository root

By hand (L1143): a `uv.toml` above a checkout applies to a project with no
`[tool.uv]` table and not to one that has it (uv 0.11.32, an `index-url`
that cannot resolve). A hosted uv project carries `[tool.uv]`, and no
crawler or VEX reader asks for the settings above.
