# The undo on the machine that installed the patch (#3084, #3045)

Scratch tests for the real-tool suites (never committed to `main`) and one
shell row. Entry 12-24 21Z.

- `nuget_undo_warm.rs`: append to
  `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (it uses the
  suite's `Dotnet`, `Sandbox` and `Backend`). Nine rows: hosted and
  vendored, with and without a lock, undone by `rollback`, `remove <purl>`
  and `vendor --revert`, and two dry runs. Per row: a real restore from
  nuget.org, the scan, the remedy the scan prints (delete the upstream copy
  in the global packages folder), a restore that installs the patched
  package into that folder, the undo's JSON codes and its human output,
  then `dotnet restore` plain, `--locked-mode` and `--force` into the same
  folder, `list`, `--force-evaluate` on a copy of the project (and that
  lock on a cold folder), and a restore after the package directory is
  deleted. `UNDO_ROWS=a,b` picks rows by label (`hosted-lock-rollback`,
  `vendored-lockless-rollback`, …); `UNDO_KEEP=<dir>` keeps each row's
  output.
- The SDK on the host: `dockerd > log 2>&1 &`, `docker pull
  mcr.microsoft.com/dotnet/sdk:8.0` (or `:10.0`), `docker create`,
  `docker cp <id>:/usr/share/dotnet <dir>`, then
  `SOCKET_PATCH_DOTNET=<dir>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1`.
- `maven_hosted_note.rs`: for the end of the `mediation` module of
  `tests/e2e_redirect_maven_build.rs`: drop the file's last `}` and append
  this file (it ends with that brace).
- `gradle_hosted_note.rs`: append to `tests/e2e_redirect_gradle_build.rs`.
  Both: the scan, a build that takes the patched jar, `rollback` (its JSON
  warnings on a dry run, then its human output), and an offline build
  straight after.
- `note_rows.sh <cli> <bench> <work-dir> <scenario>...`: per hosted
  scenario of `socket-patch-bench` (`maven/hosted`, `gradle/hosted`), a
  hosted scan, then `rollback --yes` plain and with `--json`: the exit, the
  `Note:` line and the run-level warning codes. The other scenarios' undo
  needs the upstream registry, which the bench's environment cuts off.

```
cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build --test e2e_redirect_maven_build --test e2e_redirect_gradle_build --no-run
<test binary> scratch_undo_on_the_machine_that_restored --ignored --nocapture      (from crates/socket-patch-cli)
<test binary> scratch_reinstall_note_after_a_hosted_maven_rollback --ignored --nocapture
<test binary> scratch_reinstall_note_after_a_hosted_gradle_rollback --ignored --nocapture
git checkout -- crates
```

On 585a105, SDK 8.0.428: after every undo of a locked project the three
restores fail NU1403 and the folder keeps the patched package;
`--force-evaluate` exits 0 and writes the patched `contentHash` into the
lock; without a lock (vendored) the restores exit 0 and keep the patched
package; deleting `<folder>/newtonsoft.json/13.0.3` puts the upstream one
back. `rollback` prints the generic reinstall Note, `remove` and
`vendor --revert` nothing. A hosted pin with no lock is refused by
`rollback` (`hosted_wiring_contested`), as the contract says.

Maven 3.9.11 and Gradle 8.14.3 (both DSLs): `rollback` prints the same
Note, and the offline build straight after takes the upstream jar. The
suffixed copy stays in the local repository, unused.

The NuGet rows take about 70 seconds, the Maven row 20, the Gradle row 70,
once the suites are built (two minutes for the first, seconds for the
others).
