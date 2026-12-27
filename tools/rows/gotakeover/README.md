# gotakeover: the command a Go takeover's undo names

Rows for the 12-27 17Z comment on #3109. Agent mode patches a Go module
through a `replace` onto `.socket/go-patches/`. A vendored run takes
that redirect over and each undo warns "run `socket-patch apply` to
restore it". A vendored `scan` or `get` moves the manifest record into
the ledger, the undo drops the entry, and `apply` then prints "No
patches to apply.", exits 0 and leaves the upstream module in the build.
The standalone `vendor` keeps the manifest record, and `apply` works
there.

- `scratch_any.rs`: a second test for `../undofail/scratch_drive.rs`.
  It starts the suites' stand-in for the patch service for any command
  (`scratch_run` starts it for `vendor` and `repair` only), so a
  vendored `scan` or `get` can download its artifact while
  `../cargovendor/cargoapi.py` answers the patch API. Append it to the
  copy in `<repo>/crates/socket-patch-cli/tests/` (never committed).
- `rows.sh <cli> <repo> <work dir> [port]`: `../gotools/mk.sh`, a
  module that requires `example.com/upstream v1.0.0` and prints its
  greeting, `apply --offline`; the control (standalone `vendor`,
  `vendor --revert`, the named command); then `scan --mode vendored`
  and `get --mode vendored` as the takeover, each with `vendor
  --revert`, `rollback` and `remove <purl>` as the undo and the command
  the undo's warning names; then the two agent-mode commands after the
  undo. Each step prints the manifest and ledger counts, the `replace`
  target and what the app prints.

Never run a plain `vendor` here without the stand-in: it asks the
public patch API, which this sandbox refuses.

12-27 17Z, `main` 585a105, go 1.27.5: all six takeover and undo pairs
end with `apply` exit 0, "No patches to apply." and `PRISTINE`. The
control ends `PATCHED`. With the patch beside the 17Z entry the undo
names `socket-patch get pkg:golang/example.com/upstream@v1.0.0 --mode
agent`, which ends `PATCHED`; the control still names `apply`.

Also run by hand that day:
- `go mod tidy` after the agent patch and again after the takeover
  (`go.sum` loses the module's two lines), then `vendor --revert`: the
  lines are back and a default `go build` passes. Clean.
- The vendored module, then `scan --mode agent`, `get <purl> --mode
  agent` and `apply`: each leaves it vendored (`[skip] … (vendored)`),
  `vex` attests `not_affected`, `vendor --check` verifies. The scan's
  closing line counts it as left to patch (#2304). The `get` writes a
  manifest record beside the ledger entry.
- `rollback --preserve-state` over the takeover: the entry stays, so
  `apply`, `vendor` and `get --mode agent` each change nothing (#2455's
  12-05 comment, #3023); `vendor --revert` then drops the entry.
- 17 commands under `--silent` on the agent, vendored and reverted
  project, the takeover included: nothing on either stream.
- The mode switches under `--json`: stdout is one document each time.
