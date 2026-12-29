# uv's no-sources settings against core's refusal

`row.sh <label> <[tool.uv] body|-> <uv.toml|-> [parent uv.toml|-]` and
`scriptrow.sh` (a PEP 723 script beside a project): a project with one
dependency, a wheel of it on a find-links index and another under
`[tool.uv.sources]`; `uv lock`, then where the lock takes the package from.
`mkwheel.py` writes a one-module wheel.

24 rows on uv 0.11.32 (entry 12-29 23:40Z): each agrees with
`refuse_uv_no_sources` and `refuse_uv_script_no_sources` (core
`utils/python_script.rs`): a `uv.toml` replaces `[tool.uv]` whole, even an
empty one; `no-sources = false` switches the package list off, also across
the script and the project; the lists add up; names are normalized; a parent
`uv.toml` governs only while the project has no `[tool.uv]`; `[tool.uv.pip]`
is not read by `uv lock`. Not run: `no-binary`, the user-level `uv.toml`
and `UV_NO_SOURCES` (the refusal reads neither; a machine's own setting).
