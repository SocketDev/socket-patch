# Two projects, one taking the other by path; a second project below

#3059 is a nested Cargo project that loads the root's manifest through a
path dependency and keeps a lock of its own. These rows ask the same of
the other tools (#3061), and what an undo from the root does when a
project below it vendors the same patch (#3060).

All take `<work-dir> <cli> <port>` first. The JavaScript rows need
`hapi.py <port> <log> has-flag@4.0.0` running, the Python rows
`pypi/pyapi.py <port> <log> <six-1.16.0 wheel> six 1.16.0 six.py`.

- `jsrow.sh … <npm|pnpm|yarn1|bun> <vendored|hosted> [spec]`: a library
  in the root and `examples/basic` with `"mono": "file:../.."` and its
  own lock. A frozen install with a cold cache in each directory before
  the scan, after it and after `rollback`, and what the example loads.
- `uvrow.sh … <vendored|hosted> [example|lib|apart]`: the same on uv
  (`[tool.uv.sources] mono = { path = …, editable = true }`). `example`:
  `examples/basic` takes the root. `lib`: the root takes `libs/lib`,
  which keeps its own lock. `apart`: the control, no path source. Prints
  `uv sync --locked`, `uv lock --check` and what `uv lock` then changes.
- `uvrelock.sh … <vendored|hosted> [example|lib]`: `uvrow.sh`'s tree
  (run that row first), the scan, the `uv lock` uv asks for, a commit,
  then `rollback` twice.
- `poetryrow.sh … <vendored|hosted> [example|lib]`: the two layouts on
  Poetry (`uvx poetry`), `poetry check --lock` and `poetry sync`.
- `below.sh … <uv|pip> <rollback|revert|remove>`: two independent
  projects, the root and `tools/x`, both on `six==1.16.0`. A vendored
  scan from the root, then the undo from the root twice, with `vendor
  --check` after each.

12-23 09Z, 585a105, uv 0.11.32, Poetry 2.4.3: the eight JavaScript rows
and the four Poetry rows install before, after and after the undo. uv:
`uv sync --locked` exits 1 in the project that takes the other one, in
both layouts and both modes, and after `uv lock` no `rollback` finishes
(#3061); `apart` is clean. `below.sh`: `rollback` exits 1 once, `remove`
exits 1 every time, `vendor --revert` keeps the package as drifted
(#3060); the vendored Poetry rows show the same `rollback`.

By hand: a scan in `libs/lib` alone (the root's `uv sync --locked` then
exits 1); `scan --mode hosted` over `below.sh`'s vendored tree (the root
is left vendored on the first run); a newer patch over that tree (a
second `pyapi.py` with `PYAPI_UUID`: both projects take it, clean).

- `gemrow.sh <work-dir> <cli> <url> <hosted|vendored> <example|lib>`: the
  layouts on Bundler. The gem `mono` (`gemspec` in its `Gemfile`,
  `add_dependency "rack", "3.2.9"`) and a second project that takes it with
  `gem "mono", path:`; each has its own lock. Needs
  `../wrapgem/svc.rb … rack 3.2.9 …` at `<url>` and `BUNDLE_USER_HOME` /
  `GEM_HOME` in a work directory. Cold frozen installs, the loaded
  `rack.rb` and `bundle lock` in both projects before the scan, after it
  and after the undo (`UNDOCMD=rollback` for the vendored rows:
  `vendor --revert` covers the one directory it runs in).

12-23 11Z, Bundler 4.0.18: four rows clean. Both projects load the patched
rack after the scan, `bundle lock` changes nothing, and `rollback` from the
root restores both byte for byte (two vendored projects holding one patch
included: #3060's walk is PyPI's).
