# cargovendor: the vendored refusal's remedy in a `cargo vendor` project

Rows for #3109. Vendored mode refuses a crate that a `cargo vendor`
tree provides (`already_vendored_in_tree`) and names `apply` as the way
on. A vendored `scan` or `get` keeps no manifest record, so `apply`
prints "No patch manifest found; nothing to apply.", exits 0 and
patches nothing. The hosted refusal for the same project names
`scan --mode agent`.

- `cargoapi.py <port> <log> <purl> <uuid> <file-key> <before-file>
  <after-file>`: a patch API that offers one patch: batch, by-package
  search and the view with the after blob inline. Use `--api-url
  http://127.0.0.1:<port> --api-token tok --org o --patch-server-url
  http://127.0.0.1:<port>`.
- `rows.sh <cli> <work dir>`: builds the project (real cargo, `hex`
  0.4.3, `cargo vendor` and the config it prints), then the vendored
  scan, the named remedy, the vendored `get`, and the two agent-mode
  controls on fresh copies. Prints each exit and what the app prints.

12-27 15Z, `main` 585a105: the scan and the `get` exit 1 with the
refusal; `apply` exits 0 and the app prints `ab`; both controls exit 0
and the app prints `AB`. With the patch beside the 15Z entry the refusal
names `socket-patch get pkg:cargo/hex@0.4.3 --mode agent`.

Also run by hand that day, not in the script:
- A manifest record already there (`../nugetout/stage_file.py`), then
  `apply --offline`: patched, `AB`. `vendor` through
  `../undofail/drive.sh` over the same project: the same refusal.
- A vendored npm package beside the crate (`../stage.py` and the drive):
  `get pkg:cargo/hex@0.4.3 --mode agent`, `scan --mode agent` and
  `scan --mode agent --ecosystems cargo` each patch the crate and leave
  the npm lock reference and ledger entry as they were. The stand-in
  offered no npm patch.
- The crate vendored first, then `cargo vendor` (with a second
  dependency, so a `vendor/` directory is written): `vendor/` holds the
  other crate only, the build prints `AB`, `vex` attests `not_affected`
  with no warning, `vendor --check` passes (L1439's leftover row).
