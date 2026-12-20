# Installs that link each file into a shared cache, under agent mode

`row.sh <work-dir> <cli> [uv|bun|yarn ...]`: two projects per tool on one
cache, installed with uv `link-mode = "symlink"`, Bun `--backend=symlink`
and Yarn berry `nmMode: hardlinks-global`. In the first project: `apply
--offline` (the record comes from `../stage.py`), which copies hold the
patch (the project's, the cache's, the second project's) and what kind of
file each is, `apply --check`, `vex`, the tool's own install again,
`rollback`, the copies again.

The Yarn row needs `YARN_BERRY=<yarn.js of npm i @yarnpkg/cli-dist@<v>>`.
The script unsets the variable before it runs Yarn: Yarn reads every
`YARN_*` variable as a setting and stops on one it does not know.

Entry 12-20 11Z: clean for uv 0.11.32, Bun 1.4.4 and Yarn 4.9.4. Each
tool links files, not the package directory. The apply replaces the
project's link with a file of its own (a hard link count of 3 becomes 1
and 2), the cache copy and the second project keep the upstream bytes,
the check is in sync, `vex` attests, the tool's install changes nothing
and the rollback restores the bytes as a file of the project's own.
