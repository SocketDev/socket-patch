# The `uv export --frozen -o requirements.txt` remedy, as printed (L1671)

Core `vendor/pypi.rs` (`sibling_lock`) names that command in
`pypi_multiple_lockfiles` when `uv.lock` is wired, `requirements.txt` still
pins the registry and the ledger entry cannot record the pin. The file may
have been exported with other flags.

`row.sh <cli> <work>` (`PORT`, `TOOLS`, `EXPORT`, `SYNC`): a uv project with
a dev group, `requirements.txt` from `uv export --frozen --no-hashes
--no-dev --no-emit-project`, a vendored scan against `../pypi/pyapi.py`,
then the file from before the scan and an empty ledger, a second scan, the
command as printed, a third scan, `vendor --check` and an install of the
file into a new venv.

On 585a105 (12-31 13Z, uv 0.11.32):

- The scan wires all three files; the requirements line becomes the wheel's
  path with the `# socket-patch vendor:` comment.
- With the ledger emptied the warning is not reached. With the package
  installed the second scan refuses with `vendor_ledger_entry_missing`
  (exit 1); without an installed copy it asks the service nothing about the
  package and exits 0 with no event. `vendor --check` exits 1 with
  `vendor_ledger_missing` either way (#2290's state).
- The command as printed writes uv's default export: the wheel's path with
  its hash, and the dev group's `iniconfig` with hashes, which the project's
  own export left out. Installing that file gives the patched `six`.

So the remedy line is reached only with a ledger entry of another flavor or
a wheel that fails verification (not built here), and the command installs
the patched wheel. What it changes is the file's shape.
