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
  events prints DIFFERENT: read it. `RO=installed` leaves the project
  writable and mounts only the installed tree read-only (`node_modules`,
  `.venv`, `vendor`, the Cargo registry, the Go module cache, the Maven
  repository, the NuGet packages folder). `THEN_RO` runs more commands
  while it is still read-only, `THEN` after the mount is gone, and the
  tree is then compared with the writable run's. The `agent` state holds
  the before-blobs an offline rollback reads.
- `nugetro.sh <cli>`: files only, no fixture: one NuGet package patched by
  an agent `apply`, then `apply` again with the packages folder on a
  read-only mount (#3029).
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

12-21 13Z on 585a105 (`RO=installed`, about 200 pairs):
- A first `apply`, `rollback` and `remove` fail their packages, exit 1,
  with `Read-only file system (os error 30)` in the event, and leave the
  tree as it was; the same command without the mount then finishes. Go's
  agent mode writes only project files and works either way.
- `apply` over an already-patched tree: `already_patched`, exit 0, in
  eight fixtures. NuGet exits 1 with `sidecar fixup failed (the files are
  already patched)`: the step asks for the delete of a `.nupkg.metadata`
  that is gone, and `unlink` of an absent name is EROFS on a read-only
  mount (#3029; green with the patch beside the 13Z entry).
- `remove <purl> --json` whose rollback fails has `events: []`;
  `rollback <purl> --json` has the `failed` event (#2942, a comment).
- Vendored mode never writes the installed tree: `vendor`, `--check`,
  `--revert`, `rollback`, `remove`, `repair`, `list` and `vex` give the
  writable rows in all ten, and so does a first `vendor`.

Files only, no fixture (each row once writable, once on the mount):
- `ro.sh <work> <cli> <state-dir> <subdir> <command…>`: the command on a
  copy of `<state-dir>` at `<work>/proj`, writable and with `<subdir>` on a
  read-only bind mount; `THEN='<command>'` runs one more while it is still
  read-only. Prints the exit code, the events and what changed in the copy.
- `gemext.sh <work> <cli>`: a Bundler project with a native gem (bcrypt
  3.1.20), a record that changes a C source, the rebuild, then the rows
  through `ro.sh`, and the `--no-gem-native-rebuild` rows (flag and
  variable). Needs ruby, bundler, gcc and rubygems.org.
- `mvnrow.sh <work> <cli> both|none|stale` (with `mvnmk.py`): a leaf record
  for a pom in a local Maven repository whose checksum files match, are
  absent, or describe another file.

12-21 15Z on 585a105:
- The native gem: `apply` again, `apply --check`, `list`, `vex` and
  `repair` answer as on the writable copy with `vendor/bundle` read-only;
  `rollback` and `remove` exit 1, name the errno (`remove`: #2942) and
  leave the tree. A writable `rollback` leaves the installed tree byte for
  byte.
- `--no-gem-native-rebuild`: as the contract states (`apply` exit 0 with
  the warning, `apply --check` exit 1, `vex` omits the package, a later
  `apply` rebuilds and both then attest).
- The Maven repository: 30 rows, each no-op row as the writable one.
