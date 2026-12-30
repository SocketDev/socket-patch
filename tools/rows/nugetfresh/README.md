# NuGet rows that need the SDK: a fresh machine, `dotnet pack`, a command-line source

`fresh_and_pack.rs`: append to
`crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`, run, take out.

```
SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
<test binary> scratch_nuget_ --ignored --nocapture --test-threads 1    (from crates/socket-patch-cli)
```

- `scratch_nuget_agent_on_a_fresh_machine`: machine A restores, takes an
  agent-mode patch and commits `.socket/`; machine B is a checkout with a
  cold global packages folder. `apply` before B's restore, B's restore,
  `apply --offline`, three more restores (`--locked-mode`, `--force`,
  `--force-evaluate`), a scan, `vex`.
- `scratch_nuget_pack_after_a_pin`: `dotnet pack` with no pin, after a
  hosted and after a vendored scan: its exit, and the dependency line of
  the packed nuspec.
- `scratch_nuget_restore_with_a_command_line_source`: a pinned project on
  a cold folder, restored plain, with `--source <nuget.org>` (and
  `--locked-mode`) and with `-p:RestoreSources=`, hosted and vendored, with
  and without a lock; `vex` after each.

Entry 12-30 03Z, SDK 10.0.405, 585a105: all clean. B is patched after its
own restore and stays patched; the nuspec is the control's; a command-line
source stops the restore with NU1100 and never installs the upstream
package (the row #2755's comment gives for `RestoreSources`).

The suite's `Backend` sends no before-blob and its blob host is not the
stand-in, so `rollback` and an online `apply` with no committed blobs
fail here for the instrument's reasons. Those two rows say nothing.
