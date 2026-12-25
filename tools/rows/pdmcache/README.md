# PDM's package cache under agent mode

`row.sh <work-dir> <cli>`: two PDM 2.29.7 projects (through `uvx`) that
share one package cache, `install.cache_method` `symlink` and `hardlink`.
Per project: `apply --offline`, which copy holds the patch (the project's,
the cache's) and what kind of file each is, `apply --check`, `vex`, `pdm
sync`, `rollback`. Then a same-size patch over a precompiled timestamp
`.pyc`, and which code Python runs after the apply and after the rollback.

Since PDM 2.13 the `symlink` method links each file of a release into
`<cache>/packages/<wheel>.cache/`; the directories are real. (PDM 2.0 to
2.12 linked the package directory, which `patch/shared_store.rs` refuses
by its `referrers` marker; not run.) PDM writes the `RECORD` rows of
linked files with an empty hash.

Entry 12-20 09Z: clean. The apply replaces the link with a patched file
of the project's own, the cache copy and its link count of 1 are
untouched, the check is in sync, `vex` attests, `pdm sync` changes
nothing and the rollback leaves the cache's bytes. Python runs the
patched code after the same-size apply and the original after the
rollback (both writes give the file a new mtime).

## 12-25 11Z: the cache under hosted and vendored mode (#3091)

PDM names the unpacked wheel `<cache>/packages/<wheel file name>.cache`
and reuses a directory that exists (`PackageCache.cache_wheel`). A hosted
or vendored patched wheel keeps the registry's file name. `ROWS_HOME`
holds `sp-main`; `PDM` is the binary (`UV_TOOL_DIR=<dir>
UV_TOOL_BIN_DIR=<dir>/bin uv tool install pdm==2.29.7`); the patch
service is `../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six 1.16.0
six.py`. Each install runs proxied first and again without the proxy
variables when that fails (the loopback note in `../pylockundo/README.md`).

- `modes.sh <label> <hosted|vendored> [rollback|revert|remove]`: project
  A is scanned, project B on the same cache never is. `ORDER=warm`
  (default) installs the upstream build before the scan, `ORDER=cold`
  scans first. Per step: which build `import six` loads and what kind of
  file it is. `CACHE=false` is the control, `METHOD=hardlink` the other
  link method, `CLEAR=1` adds `pdm cache clear packages` after the undo.
- `newer.sh <label> <mode> <1|2>`: phase 1 installs the first patch; then
  restart `pyapi.py` with `PYAPI_UUID=<another>` and
  `PYAPI_MARKER=$'\n# socket-patched-v2\n'`; phase 2 scans again and
  installs.
- `remedy.sh <label> <mode> <off|rm>`: the two ways out, after the scan
  and after the undo: `pdm config -l install.cache false`, or deleting the
  cache directory, each followed by `pdm sync --reinstall`.

On 585a105 with PDM 2.29.7, both modes. Warm: every install after the scan
keeps the upstream build, a new environment too; hosted warns
(`redirect_pypi_stale_install`) and `vex` exits 1; vendored prints nothing
and `vex` attests with `vendored_tree_out_of_sync`. Cold: A holds the
patch, B installs it too, and after the undo `pdm sync --reinstall` keeps
it in A. A newer patch never installs. `pdm cache clear packages` removes
nothing while an environment has the package at a recorded path (its
`.referrers` file lists `.dist-info` paths and only checks that they
exist). With the cache off every row is right. Both ways out work; the
second leaves the other projects' links dangling.
