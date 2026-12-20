# A Cargo build cache older than a patch an earlier run wrote

Agent mode deletes a patched crate's fingerprints so the next build
recompiles it (#387), but only in the run that writes the bytes. The
registry copy is shared and `target/` is not, so a run that finds the crate
"already patched" can sit on a build from before the patch (#3002).

Each script takes `<work-dir> <cli>`, uses a `CARGO_HOME` of its own, real
`hex` 0.4.3 from crates.io and a record that swaps hex's lower-case table
for an upper-case one: a binary prints `ab` built from the unpatched crate
and `AB` from the patched one. Run them outside the repository (its
toolchain pin is older than the sandbox's cargo).

- `row.sh`: two copies of one project, both built before the patch; `apply`
  in A, then in B; the build, `apply --check` and `vex` in each. `UNDO=1`
  adds `rollback` in A, then in B.
- `single.sh`: one project; `target/` restored from a copy made before the
  patch (`cp -a`), and `apply -g` from another directory first.
- `builddir.sh`: a build directory that can't be resolved
  (`{workspace-path-hash}`) and a fingerprint that can't be deleted
  (`chattr +i`): the `cargo_build_cache_stale` warning, the build, the
  check, `vex`, a second `apply`.
- `below.sh`: the Cargo project below `--cwd` (refused, exit 1), at `--cwd`
  (control), and a member whose workspace root is a sibling
  (`package.workspace = "../ws"`), from the member and from the root.
- `undo.sh`: `rollback`, `rollback <purl>`, `remove <purl>` and
  `remove --skip-rollback` over a project built with the patch.

12-20 03Z on 585a105: B's `apply` says "already patched", its build prints
`ab`, the check is in sync and `vex` attests; the same for the restored
`target/` and after `apply -g`. B's `rollback` says "already original" and
the build prints `AB`. The sibling-root member keeps `ab` with no warning;
from the root it prints `AB`. Every undo recompiles. With the fix of the
03Z patch B prints `AB`, and a second `apply` over that build compiles
nothing.
