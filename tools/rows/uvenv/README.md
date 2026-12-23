# uvenv: a uv setting given in the environment of the scan

`no-sources` and `no-binary` in `pyproject.toml` or `uv.toml` are refused before a
write (#564, #1603). The same settings as `UV_NO_SOURCES`, `UV_NO_SOURCES_PACKAGE`,
`UV_NO_BINARY` and `UV_NO_BINARY_PACKAGE` are not read:
`docs/testing/uv-compatibility.md` says they "belong to the machine that installs,
which the scan cannot see". These rows set them for the scan and for every uv
command after it (entry 12-23 23Z, L1232).

```
python3 -m pip download six==1.16.0 --no-deps --only-binary :all: -d <wheels>
python3 ../pypi/pyapi.py 8490 <log> <wheels>/six-1.16.0-py2.py3-none-any.whl six 1.16.0 six.py &
./rows.sh <work> <cli> 8490 hosted control
./rows.sh <work> <cli> 8490 hosted nosources UV_NO_SOURCES=1
./rows.sh <work> <cli> 8490 hosted nobinary UV_NO_BINARY=1          # also vendored
./rows.sh <work> <cli> 8490 hosted filecontrol "FILE:no-binary = true"   # the line goes into uv.toml
```

A row prints the scan's exit and summary, the source it wrote, then `uv lock --check`,
`uv sync --locked`, `--frozen` and plain, whether uv rewrote the lock, `uv run` and
`vex`. Each row takes a new directory and deletes nothing.

The three spellings of a `tool.uv` table (`[tool.uv]`, `[tool]` with `uv.x = …`,
`[tool]` with `uv = { … }`) over a project with no lock were run by hand with the
same stand-in (L1231): `uv venv`, `uv pip install six==1.16.0`, `scan --mode vendored`.
