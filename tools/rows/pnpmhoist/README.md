# Agent mode over a pnpm install laid out under a setting (entry 12-28 11Z)

`rows.sh <dir> <cli>`: two projects A and B on one store of their own
(`is-odd@3.0.1`, which brings `is-number@6.0.0`, and `left-pad@1.3.0`),
installed by the pnpm on `PATH` under `PNPMWS` (appended to
`pnpm-workspace.yaml`) or `NPMRC`. Agent records for `is-number` and
`left-pad` are staged in A by `../stage.py`; then `apply --offline`, what A
and B load (through the root and through `is-odd`) and each file's link
count, the store's content files, `apply --check`, `vex`, `list`, a new
install of B from the store, `rollback --offline`, and A's tree against
before the apply. No patch service.

On 585a105, pnpm 10.28.0, each clean (A loads the patched bytes on every
path, B and the store keep the upstream bytes, the undo restores them; the
only difference left in A is the link count of the two files, 3 before and
1 after):

- no setting (the control);
- `PNPMWS='shamefullyHoist: true\n'`: the install record says
  `publicHoistPattern: ['*']` and `is-number` is linked at the root;
- `PNPMWS='publicHoistPattern:\n  - "*number*"\n'`;
- `PNPMWS='packageImportMethod: copy\n'`, `hardlink`, `clone-or-copy`
  (`copy` and `clone-or-copy` install regular files with one link on ext4).
