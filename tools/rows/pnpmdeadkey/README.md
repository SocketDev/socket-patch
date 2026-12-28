# The `pnpm.overrides` key a vendored run writes, on pnpm 11 and later (entry 12-28 15Z)

`rows.sh <work> <cli> [workspace|single]`, with the pnpm on PATH (a shim
for 11 or 12): a vendored scan against `../hapi.py` writes the override to
`pnpm-workspace.yaml` and to `package.json`'s `pnpm.overrides`. pnpm 11
and later then warn on every command that the `pnpm` field of
`package.json` is no longer read. The row prints the warning, deletes the
field as the warning suggests, and runs the frozen install on a store of
its own, `vendor --check`, `vex`, `list`, a second scan, `rollback`, and
the tree against the first commit.

On 585a105, pnpm 11.29.1 (workspace) and 12.31.0 (both shapes): clean.
With the key deleted the install is patched, the check verifies, `vex`
attests, the second scan says `already_vendored` and does not put the key
back, and the undo leaves the first commit's tree. The warning itself is a
line of noise the scan causes on those releases (entry 12-23 05Z has it
too); not filed.
