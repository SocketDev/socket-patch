# An environment a free-threaded CPython made

A free-threaded build (`python3.14t`) keeps its packages in
`lib/python3.14t/site-packages`, and PDM's `__pypackages__` directory for it
is `3.14t`. No entry had run one before 12-22 15Z.

- `rows.sh <cli> <work-dir> [row ...]`: an agent record in a project whose
  environment each tool made with the free-threaded build (`<tool>:t`) or
  the default build (`<tool>:d`) of Python 3.14: `uv`, `venv` (pip),
  `syssite` (the release in the base interpreter, the project's venv made
  with `--system-site-packages`), `pdm`, `pdm582` (`python.use_venv`
  false), `poetry`, `pipenv`, `hatch`. Per row: `apply --offline`, whether
  the file the tool's interpreter imports changed, `apply --check`, `vex`.
  Needs `uv python install 3.14 3.14t` (PyPy is not downloadable here).

On 585a105 (12-22 15Z), uv 0.11.32, PDM 2.29.7, Poetry 2.4.3, Pipenv 2026.14.4
and Hatch 1.18.2 through `uvx`: all 16 rows patch the copy the tool's
interpreter imports (`apply` exit 0, `apply --check` exit 0, `vex`
`not_affected`). Poetry names the venv `-py3.14` for both builds.

`PYV=3.15 rows.sh …` runs the same rows on another minor (12-23 05Z). uv
0.11.32 offers 3.15 as a beta only; `uv pip install --target <dir>
uv==0.14.0`, then `<dir>/bin/uv python install 3.15.3 3.15.3+freethreaded`
puts both builds where `rows.sh` looks. On 585a105 all 16 rows on Python
3.15.3 patch the copy the tool's interpreter imports.
