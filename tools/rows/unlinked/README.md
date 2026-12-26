# A pnpm store entry that no link leads into, under the write (entry 12-26 03Z, #3097)

`vex` and `apply --check` leave out an unlinked `node_modules/.pnpm` entry that holds
other bytes than the linked entry of its version (#2353). `apply`, `rollback` and
`remove` visit every entry. These rows ask what the write does with one.

- `lib.sh`: `mk`, `stage`, `peer`, `run` over a real pnpm project at `$R/fx/pn`
  (`left-pad` 1.3.0, `ms` 2.1.3, `is-number` 7.0.0; `CI=1 pnpm install --store-dir …`)
  with two agent records staged by `../stage.py`. A second entry is a copy of the
  first under another name; append a line to its `index.js` for "other bytes".
- `drop_patch.sh <pnpm> <work>`: the real route to such an entry: `pnpm patch`,
  `pnpm patch-commit`, `pnpm patch-remove`. Then `apply`, `apply --check`, `vex`,
  the undo, and what clears the entry.

12-26 on 585a105, pnpm 10.28.0 and 12.30.1: `apply` exits 1 on every run ("store copy
… failed to patch", `hash_mismatch`), `apply --check` exits 0 and `vex` attests;
`rollback` and `remove` exit 1. `pnpm install` and `pnpm install --force` keep the
entry; `CI=true pnpm prune` and `apply --force` clear it. Bun 1.4.5 (isolated linker)
keeps one entry through `bun patch` and its removal: no row there.

Names of a second entry and the events of the one package (`apply --json`):
`left-pad@1.3.0_peerx@1.0.0` (decodes): one event. `left-pad@socket-<id>+1.3.0`,
`left-pad@file+…tgz`, and any entry of a package with `_` in its name
(`string_decoder@1.3.0_peerx@1.0.0`): two events, `applied` and a phantom
`skipped`, or two `failed` (the comment on #3097). A real leftover of the first
name: `../hapi.py`, a hosted scan on pnpm 11.20 or later, `pnpm install`,
`rollback`, `pnpm install`.

Without `CI=true`, `pnpm prune` in a shell with no terminal stops at a prompt and
removes nothing.
