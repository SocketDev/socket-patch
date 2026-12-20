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
