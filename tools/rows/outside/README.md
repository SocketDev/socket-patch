# A second copy of a patched release from outside the registry

A workspace whose root takes `ms@2.1.3` from the registry and whose member
takes the same release as a `file:` tarball, a `file:` directory or a
tarball URL. `hapi.py <port> <log> ms@2.1.3` (one directory up) serves the
patch. Set `ROWS_HOME` to a work directory that holds `sp-main`.

- `outrow.sh <tool> <port> [tgz|dir|none]`: npm, pnpm, Yarn 1 or Bun.
  The scan with `--vex`, the tool's frozen install in a fresh copy, `vex`,
  and in vendored mode (`MODE=vendored`) `vendor --check`. Prints which
  installed copies carry the patch.
- `bunrow.sh <port> <shape>`: Bun only, in JSON. Shapes: `member-tgz`,
  `member-url`, `alias-tgz` (no member; the tarball under another name),
  `member-dir`, `control`. `LOCKB=1` makes Bun write `bun.lockb`. After the
  hosted scan it runs `list`, `vex`, `rollback`, `remove`, a rescan,
  `scan --vex`, `vendor` and a vendored scan, each on a copy of the scanned
  project, and says whether the lock is as before the scan. `BIN=<name>`
  runs another binary of `ROWS_HOME` (a fix beside `sp-main`).

- `twolock.sh <port> <npm|pnpm> <alias-tgz|member-tgz>`: the Bun project
  with a second npm-family lock made from the same manifest, so both locks
  hold the copy. `STALE=1` (with `alias-tgz`) writes the second lock before
  the copy is declared. Hosted scan, `list`, `rollback`, `list`; after each
  step, which locks still name the patch server.
- `stale2.sh <port> <with-copy> <stale>`: the same four steps for any pair
  of npm, pnpm, Yarn 1 and Bun: `<stale>` is locked first, then the copy is
  declared and only `<with-copy>` is locked again.

Both take `BIN=<name>` like `bunrow.sh`.

On `main` at 585a105 the Bun tarball shapes end with a pin `list`,
`rollback`, `remove` and `vendor` refuse (#2986); pnpm and Yarn 1 manage
theirs; npm resolves both declarations to the `file:` copy and refuses
before it writes. Standalone `vex` exits 2 on all of them (#2341). With two
locks, `rollback` exits 0 after restoring one of them and leaves the other
pinned (#2987): every `stale2.sh` pair, and every `twolock.sh` row.
