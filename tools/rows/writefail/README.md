# A write that fails at the filesystem

`chattr +i` on a file makes a write in place, a rename over it and an
unlink fail with EPERM, for root too (ext4 here); on a directory, nothing
can be created, renamed or removed in it. That injects a failure at the
moment a run commits a file, in a sandbox where permission bits do not
bind. The rollback suite does the same on macOS with `chflags uchg`.

- `immrows.py <bench> <cli> <work-root> <tool>...`: per hosted bench
  fixture, a plain scan names the files a scan changes; then, once per
  file, the scan runs again from the pristine tree with that file (or, for
  a file the scan creates, the project directory) immutable. `CLEAN`: the
  run failed and the work directory is the one it started from. `HALF`:
  it failed and left something else. `LIES`: it exited 0 with another tree
  than the plain run's. `IMM_CMD="rollback --yes --json"` runs the undo
  from the scanned tree instead (only Hatch, Maven and Gradle restore
  without a registry stand-in).
- `agentfx.py <cli> <immrows work-root> <tool>...`: agent mode on a
  finished fixture (nuget, pip, cargo, composer, bundler, golang). One
  installed file gets an offline record; `apply`, then `rollback`, each
  again per changed file with that file immutable, and `apply --check`
  after every row.
- `agentimm.py <cli> <work-root>`: a hand-made npm project, a two-file
  patch and a one-file patch: `apply`, `rollback`, `remove`, `repair` with
  one installed file immutable, then with the manifest or the blob store
  immutable. After each row: which files hold patched bytes, which records
  the manifest has, `apply --check` and a standalone `vex`.
- `rm_repro.sh <cli>`: the transcript of #2942 (`remove` and `rollback`
  with the manifest immutable, with and without `--json`, and the way out).
- `vendimm.py <cli> <work-root> <port> <port-newer> <tool>...`: vendored
  mode on a project locked by the real tool (npm, pnpm, yarn1, bun against
  two `../hapi.py`; uv, po, rq against two `../pypi/pyapi.py`,
  `PORTS_PY=<port>,<port-newer>`): the scan, a newer patch, `vendor
  --revert`, `rollback` and `remove`, each once per file it changes with
  that file immutable. For every row that is not `CLEAN` or `SAME`: the
  failed events, `vendor --check`, the tool's frozen install in a fresh
  copy, and the command again with the flag cleared. `ROWS=update` runs
  one step.
- `migimm.py <cli> <work-root> <port> <stage.py> <tool>...`: a change of
  mode on a project locked by the real tool (npm, pnpm, yarn1, bun against
  one `../hapi.py`; `<stage.py>` is `../stage.py`, for the agent record):
  `vendor` over hosted pins (the eject), `scan --mode vendored` over
  hosted pins, `scan --mode hosted` over a vendored project, a vendored
  and a hosted scan over an agent record, and `get` in both modes, each
  once per file it changes with that file immutable. Verdicts and the
  follow-up of a row are `vendimm.py`'s. `ROWS=vhost` runs one step.

12-19 11Z, `main` 585a105, seven tools: the scan and the update commit all
their files or none (`vendor_commit_failed`). An update that cannot delete
the replaced patch's artifact reports it removed (#2988). Every undo fails
or warns with the path and the error, and the same undo run again
finishes; on pnpm and uv an undo that fails on its second file leaves a
lock the manifest disagrees with until then.

12-19 13Z, `main` 585a105, four tools: 64 of 80 rows fail with the tree as
it was. A scan over an agent record that cannot rewrite the manifest warns
(`vendor_manifest_migration_failed`, `hosted_manifest_cleanup_failed`) and
finishes on the next run. A hosted takeover that cannot delete the
vendored artifact says it reverted it and warns of nothing (#2990); run
again it leaves the directory, and `vendor --revert` sweeps it.

An exit-0 row is not a finding by itself: a vlt scan that cannot remove a
stale installed copy says so in `redirect_vlt_reinstall_required`, and a
gem refresh that cannot delete the copy it replaced leaves it under
`.socket-patch-refresh/` with the new copy in place.

Always `chattr -R -i <work-root>` before deleting a work directory.
