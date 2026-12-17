# A patch update on every hosted bench fixture

`socket-patch-bench serve <tool>/hosted` builds a hosted project for 21
tools and serves its patches. `flip.py` sits in front of it and gives every
patch a second uuid, so one fixture can be scanned, then scanned again with
a newer patch on offer, with its pin withdrawn, or with its pin withdrawn
and a replacement on offer. The artifacts keep their bytes, so an update
should leave the files a first scan against the newer patch writes.

- `flip.py <api-port> <patch-port> <upstream-api> <upstream-patch> <mode-file>`:
  the proxy. The mode file holds `plain`, `flip` (the old uuid `not_found`,
  the new one on offer), `newer` (the old uuid still granted) or `gone`
  (every pin `withdrawn`, nothing on offer). Requests are logged beside it.
- `wd.sh <tool> <api-port> <patch-port>`: the five rows of one fixture (its
  header lists them). Set `W`, `BENCH`, `SP_BIN`.
- `sum.py <tool dir>`: each row's status, events and warning codes, and the
  three tree comparisons.
- `up.sh <tool dir>`: start the bench server and the proxy again for a
  finished directory. `row.sh <tool> <label> <snapshot> <mode> [args]`: one
  more scan from a snapshot.

For `rollback` or `remove`, copy `cmd.sh`, replace `scan --json` and add the
registry stand-in the undo needs (`SOCKET_NUGET_URL=http://127.0.0.1:<port>`
over a directory holding `v3-flatcontainer/<id>/<ver>/<id>.<ver>.nupkg`).
The bench fixtures are synthetic: confirm a finding in the CLI's own
harness (`tests/in_process_scan_withdrawn.rs`) before filing it.

## A newer patch with other bytes, `get`, dry runs (2026-12-17 15Z)

- `flip.py` also has `flipb` and `newerb`: as `flip` and `newer`, with the
  first digit of every hash string of the flipped patch changed. That is a
  newer patch with other bytes for the tools whose hosted scan does not
  read the artifact (17 of 21). In `newer` modes a request that names one
  patch (its view) is answered for either uuid.
- Yarn 1, uv, Bundler and vlt read the artifact, so they need real bytes:
  `salt.patch` gives the bench's patched sources a `BENCH_PATCH_SALT`
  (apply, `cargo build -p socket-patch-bench`, copy the binary as
  `BENCH_B`, `git checkout` the crate). `two.py` sits in front of the
  plain bench and the salted one (modes `plain`, `flipB`, `newerB`).
- `wdb.sh <tool> <api-port> <patch-port>` (digests) and `wdt.sh` (bytes,
  needs `BENCH_B`): a first scan, a fresh scan of the newer patch, the
  update, a rescan, and the update with the old uuid `not_found`.
  `sumb.py <tool dir>` prints them.
- `getrows.sh <tool> <b|t>` on a finished `wdb.sh` (`b`) or `wdt.sh` (`t`)
  directory: `get <purl>` on the pristine project and over the old pin,
  `get --id <newer>`, and `get --id <older>` over the newer pin.
  `sumg.py <tool dir>` prints them. `LOWER=1` spells the purl in lower
  case: the bench matches a purl exactly, and a NuGet purl of the lock's
  spelling is `notFound` there (the service folds it).
- `dryrows.sh <tool> <b|t>`: six `--dry-run` rows, each compared with the
  whole work directory it started from (the home directory included).
