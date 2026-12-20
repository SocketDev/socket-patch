# NuGet: what MSBuild imports beside the project file (#3003, #3005)

The NuGet lock reader and the agent crawler each read one place: the
project file for `NuGetLockFilePath`, `<project>/obj/project.assets.json`
for the restore. MSBuild also imports the nearest `Directory.Build.props`
and `Directory.Build.targets`, and those can move both.

- `rows.rs`: a scratch test to append to the repository's suite
  `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (it uses the
  suite's `Dotnet`, `Sandbox`, `Backend` and `socket_patch`). Eight rows
  through vendored and hosted mode: the property nowhere, in the project
  file (a literal, an expression), in `Directory.Build.props` at the
  repository root (a literal, an expression, with the scan started in
  `src/App`, with a stale default lock beside the project) and in
  `Directory.Build.targets`. Per row: the lock NuGet reads, the scan's
  exit, status and codes, whether that lock was re-pinned, and a cold
  `dotnet restore`. `ROWS_UNDO=1` runs `list`, `vendor --check`,
  `rollback` and `vendor --revert` on the scanned project instead.
- The SDK on the host: `dockerd > log 2>&1 &`, `docker pull
  mcr.microsoft.com/dotnet/sdk:8.0`, `docker create`, `docker cp
  <id>:/usr/share/dotnet <dir>`, then `SOCKET_PATCH_DOTNET=<dir>/dotnet
  SOCKET_PATCH_DOTNET_E2E_REQUIRED=1`. The 16 rows take 40 seconds.

Entry 12-20 05Z: the five `Directory.Build.*` rows wire the Socket source,
say `success`, leave the lock on its upstream hash and fail every later
restore with NU1403. The red tests for #3003 and #3005 are the `.patch`
beside that entry (`git am` on 585a105; both fail there).

What real MSBuild does (SDK 8.0.428): a relative `NuGetLockFilePath` is
relative to the project; props, then the project file, then targets, the
last assignment wins; only the nearest `Directory.Build.props` is
imported. `UseArtifactsOutput` in `Directory.Build.props` writes the
restore to `artifacts/obj/<project>/project.assets.json`.
