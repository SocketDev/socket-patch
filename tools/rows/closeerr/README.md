# A write the filesystem refuses when the file closes (entry 12-26 21Z, #3101)

sshfs writes behind by default: `write(2)` succeeds, and a write the server refused (a full
remote disk) is reported by the `fsync` or the `close` of that descriptor, once. NFS reports
there too (`close(2)`); the kernel here has no NFS client, so sshfs is the real mount.

- `mount.sh <work> [sshfs options]`: a 6 MB tmpfs (`<work>/remote`) seen through sshfs
  (`<work>/mnt`) by a loopback sshd with throwaway keys. `disable_hardlink` refuses `link(2)`.
  Undo: `fusermount3 -u <work>/mnt; kill $(cat <work>/run/sshd.pid); umount <work>/remote`.
- `prim.py <mnt> <remote>`: the mount's own answer with the remote full (write ok; fsync on the
  same descriptor EIO; close EIO and 0 bytes; fsync on a new descriptor ok). Run it first.
- `ksweep.py <label> <fresh tree> <remote> <mnt> <pages> -- <cli args>`: the command with K
  pages (4 kB) free on the remote, K = 0..pages (`FROM=<k>` starts later), each from a fresh
  copy. Verdicts: `= room`, `clean` (failed, the start's files), `half`, `LIES` (exit 0, other
  files than the run with room). `PRE="<cli args>"` runs first with room, `READER="<cli args>"`
  runs after on the remote copy, `ALL=1` digests `node_modules` too, `ERR=1` prints the error
  text, `RAW=1` the output of a `LIES` row, `CLI=<binary>`.
  **Reset through the mount, never behind it** (the script does): a tree swapped on the remote
  reads as the old one through sshfs's and the kernel's caches, and the rows that follow are
  the instrument's (a lock that "is not JSON", a directory that "does not exist").
  A document with a timestamp (`vex --output`) reads as `LIES` at every size: read the sizes.
- `unsynced.py <strace log>`: the files a command opened for writing and closed with no
  `fsync` on that descriptor, and what each was renamed to
  (`strace -f -qq -e trace=openat,open,creat,fsync,fdatasync,close,rename,renameat,renameat2`).

The patch stand-in for the vendored and hosted npm rows is `../hapi.py <port> <log> ms@2.1.3`;
the agent record is `../stage2.py`; the hosted pnpm project is the bench's (`../bench/`).

12-26 on 585a105 (`main`), and with the patch of the entry:
- `vex --output`, remote full: exit 0 and 0 bytes (patch: exit 2 `write_failed`, no file).
- `scan --mode vendored` (npm), a lock of 32,546 bytes: exit 0 with the lock cut to 0, 4096, …
  28672 bytes at the eight sizes of 104 to 132 kB free; a lock of 489 bytes: exit 0 and 0 bytes
  at 24 kB free (patch: exit 1 `vendor_commit_failed`, the lock as it was).
- Clean: agent `apply` and `rollback` (also with `disable_hardlink`), hosted npm and pnpm
  scans, `vendor --revert` and `rollback` over the vendored one-package project.
