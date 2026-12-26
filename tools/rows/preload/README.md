# A libc call that fails, by preload (entry 12-26 19Z)

Two small shims for the debug binary (`gcc -shared -fPIC -o x.so x.c`, then
`LD_PRELOAD=x.so socket-patch ...`). A shim fails the call and nothing else, so it shows
what the command says and leaves; it cannot lose the data a real failing disk would.
The shim of the 12-04 03Z entry (in that entry's text) fails every file operation in turn.

- `noflock.c`: `flock(2)` fails with `NOFLOCK=<errno>` (default 37, ENOLCK), as on NFS with
  no lock daemon or Lustre mounted without `flock` (38, ENOSYS).
- `syncfail.c`: the Nth `fsync`/`fdatasync` fails (`SYNC_FAIL_NTH`, `SYNC_KIND=f|d`,
  `SYNC_ERRNO`, `SYNC_LOG`), as NFS reports a quota or a full disk.
- `sweep.py <label> <base tree> <subdir> -- <cli args>`: the command once plain, then once
  per sync call with that call failing; per row the exit, the error code and whether the
  tree is the start's (`CLEAN`), the plain run's (`DONE`) or another (`HALF`).
  `READER="vendor --check"` runs a reader after each row. `socket-patch.vendor.json`
  differs between any two runs, so read a `HALF` row's list before believing it.
- `../stage2.py <root> <purl> <uuid> <package dir> <file>...`: one offline agent record
  over several installed files. Do not name `package.json`: the appended line makes it
  unreadable and the package "not installed".

12-26 on 585a105:
- **flock fails** (37, 38, 95): `apply`, `rollback`, `repair`, `remove` and a wet hosted
  scan exit 1 `lock_io` ("failed to open lock file at ./.socket/apply.lock: No locks
  available"), write nothing else, and leave `.socket/apply.lock` (in a hosted project
  with no `.socket/`, the directory too). `apply` with no manifest, `apply --check`,
  `list`, `vex` and the scan previews take no lock and answer as usual.
  `patch/apply_lock.rs` (`fail`) keeps the file on purpose: it is never unlinked without
  the lock.
- **a sync fails**: agent `apply`, `rollback`, `remove`, a hosted and a vendored npm scan
  (45 rows). A failed file sync before the commit point is exit 1 with the tree as it
  was, or with the other package committed whole. A failed directory sync is ignored. A
  failed sync of the lockfile or the ledger after the journal is durable is exit 0 with
  `.socket/vendor/.commit-journal.json` left, as `utils/group_commit.rs` says; until the
  next locked command removes it, the dry runs of `vendor`, `rollback`, `vendor --revert`
  and `repair` exit 1 `vendor_commit_pending`.
