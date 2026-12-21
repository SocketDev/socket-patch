# A read-only mount, a second filesystem, a full disk

Scratch tests over the ten ecosystem fixtures, run as root (they call
`mount`). Never commit them to `main`.

`mounts.rs`: append it to a copy of `../kept/fixtures.rs` (it uses that
file's helpers) at `crates/socket-patch-cli/tests/zz_scratch_kept.rs`, then
`cargo test -p socket-patch-cli --test zz_scratch_kept <test> -- --nocapture --test-threads=1`
(`ECO=<fixture>[,<fixture>]` narrows each). Every mount is dropped when a
row ends; `mount | grep /tmp/.tmp` should print nothing afterwards.

- `read_only_mount`: `CMDS` on a fixture in `STATE` (`vendored`, `tampered`,
  `deleted`, `agent`, `fresh`), once writable and once with the project on a
  bind mount remounted read-only (`RO=root`), with the caches and HOME too
  (`RO=all`), with `TMPDIR` too (`RO=tmp`). EROFS binds root, where
  permission bits do not. A row that differs only in the order of two
  events prints DIFFERENT: read it.
- `second_filesystem`: `STEPS` per layout (`one`, `tmpdir`, `proj`,
  `store`, `socket`, `installed`), exit codes, event codes and the masked
  tree against the one-filesystem control.
- `gitignore_probe_across_a_mount`: a checkout one directory above the
  project with `.socket/` ignored at its root; the project on the same
  filesystem, on a tmpfs, and on a tmpfs with
  `GIT_DISCOVERY_ACROSS_FILESYSTEM=1`.
- `full_disk`: `CMD` with K bytes free on a tmpfs (`DISK=proj`: the
  project; `all`: the caches, HOME and TMPDIR too), K a page at a time
  until the command matches the run with room three times. After each run
  the disk gets room and the command runs again: it must finish. `PRE`
  prepares a state, `BEFORE_BLOBS=1` adds what an agent `rollback` reads,
  `THEN` runs more commands and lists what a never-vendored project lacks.

12-21 11Z on 585a105:
- Read-only project, caches, HOME and TMPDIR: `vendor --check`, `list`,
  `apply --check`, `vex` and `vex --no-verify` answer as on a writable tree
  in five states of all ten. Every dry run and wet command exits 1 with
  `lock_io` ("Read-only file system"), which the contract's lock paragraph
  states.
- A second filesystem: 200 rows, each as the control.
- A mount between the project and its `.git`: git exits 128, the ignore
  check is skipped and `vendor` exits 0 over an ignored `.socket/`, in all
  ten (#2349, a comment).
- A full disk: vendored `vendor`, `vendor --revert`, `rollback` and
  `remove`, agent `apply` and `rollback`: every failed run exits 1 and
  names "No space left on device", no file is cut short, and the same
  command with room finishes. Rows that look torn and are not: one
  package applied and the other failed, exit 1 (vendored pip requirements
  and gem, agent Go); the Cargo fixture's `.cargo-checksum.json` gaining the
  entry for the restored file; the Maven ledger without its
  created-directory records after a rerun (the undo still leaves nothing).
  With `DISK=all` an agent `rollback` for npm and pnpm keeps failing its
  manifest write up to 480 kB free: the `npm` child fills `TMPDIR` with
  node's compile cache first.
