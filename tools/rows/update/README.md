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
