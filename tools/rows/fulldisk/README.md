# The fetching commands and hosted mode on a full disk

Two drivers, run as root (they call `mount`). A tmpfs resized to its used
bytes plus K is a disk with K bytes free, for every write of a run and
for the ones that clean up. K grows a page at a time until the command has
matched the run with room three times. After each run that did not match,
the disk gets room and the same command runs once more: it must finish.
`../mounts/` holds the same sweep for the vendored and agent commands on
the ten ecosystem fixtures.

- `agentget.py <cli> <work-root>`: a stand-in patch API (batch,
  by-package, view with inline blobs, blob by hash) and a hand-made npm
  project with one installed package of three files, one of them 48 kB.
  `ROWS` is `;` between rows, `<pre> && <pre> => <command>`; a pre-step
  is a command with room, `!rm-after` (the patched blobs deleted) or
  `!rm-blobs` (the store emptied). `DISK=proj` puts the project on the
  small disk, `DISK=all` HOME and TMPDIR too. `RAW=1` prints the output.
- `hostedfull.py <bench> <cli> <work-root> <tool>...`: the bench's hosted
  fixture for each tool (`socket-patch-bench serve <tool>/hosted`), its
  scan from the fresh project with K bytes free. `FULL_CMD="rollback --yes
  --json"` sweeps the undo from the pinned project. `RO=1` runs one row
  instead: the command with the disk remounted read-only; with
  `FULL_CMD="scan --json --dry-run"` or a `vex` line that is the pinned
  project under a preview or an audit.

Verdicts: `= room`, `clean` (failed, the tree is the start's), `half`
(failed, something else is left), `LIES` (exit 0 with another tree than the
finished one), `+STUCK` (the rerun with room does not reach the finished
tree). With `DISK=all` a child tool's cache shares the disk: an agent
`rollback` starts `npm`, `yarn` and `bun`, whose caches under HOME and
TMPDIR fill it first and differ from run to run. `agentget.py` leaves npm's
out of its snapshot; yarn's and bun's still show as `+STUCK`: read the row.

12-21 13Z on 585a105:
- Agent mode, eleven rows on each disk (`get`, `get --save-only`, `scan
  --mode agent`, `apply`, `rollback`, `remove`, `repair` and `apply` with
  the patched blobs gone, `rollback` with the store empty, `get` and `scan`
  over an applied patch), 276 sizes with the project on the disk: every
  run without room exits 1 (`blob_write_failed`, `manifest_write_failed`,
  `apply_failed`, `rollback_failed`, `download_failed`,
  `sources_download_failed`), no file is cut short, no manifest is left
  unparseable, and the rerun finishes. A `get` that saved the patch and
  could not apply it says both (`downloaded`, then `failed`).
- Hosted mode, 21 tools on each disk, 382 sizes: 252 runs fail with
  `lockfile_write_failed`, "(nothing was changed)", and the tree is the
  start's byte for byte. Bundler's two sizes that exit 0 pinned the lock
  and could not refresh the installed gem: `redirect_gem_stale_install`
  says so, and the rerun refreshes it. The undo of Hatch, Maven and Gradle
  (the three that need no registry): one clean failure, then finished.
- Read-only: a hosted scan exits 1 `lock_io` and writes nothing in all 21,
  with the project alone or with HOME and the caches read-only. On a
  pinned project `scan --dry-run` and `vex --no-verify` answer as with
  room in all 21, and `vex` in the five whose synthetic copies verify.
