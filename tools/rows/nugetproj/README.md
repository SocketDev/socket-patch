# .NET project files and package sources a NuGet scan does not read (#3093, #3094; entry 12-25 17Z)

`other_project_type.rs`: append to
`crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (it uses the
suite's `Dotnet`, `Sandbox` and `Backend`), build with `--no-run`, run
`<test binary> scratch_project_file_of_another_type --ignored --nocapture`
from `crates/socket-patch-cli`, then `git checkout -- crates`.

A root `nuget.config` naming nuget.org and projects that lock
Newtonsoft.Json 13.0.3. Per row: every project restores from nuget.org; a
fresh copy of the committable files restores into an empty packages folder
per project, plain and `--locked-mode` (the control); the scan; which
locks hold the patched hash; `vendor --check`; `vex`; the fresh copy again;
after a failed plain restore, `--force-evaluate` and a cold `--locked-mode`
restore.

- `PROJ_ROWS=vendored,hosted` picks modes.
- `PROJ_KINDS` picks the second project beside `src/App/app.csproj`:
  `proj` (`tools.proj`, `Microsoft.NET.Sdk`), `notargets` (`build.proj`,
  `Microsoft.Build.NoTargets/3.7.56`), `fsproj`, `csproj` (the control),
  `addsrc` (a C# project with `RestoreAdditionalProjectSources` naming
  `feed/`, which holds a hand-made `Inhouse.Lib` 1.0.0); or the only
  project, at the root: `fsonly` (`lib.fsproj`), `fsoff` (the same with
  `DisableImplicitLibraryPacksFolder`).
- `PROJ_KEEP=<dir>` keeps each row's scan envelope, restore output, the
  scanned `nuget.config` and locks.
- The SDK: `../nugetundo/README.md` (dockerd, `sdk:8.0` or `sdk:10.0`,
  `docker cp` of `/usr/share/dotnet`).

12-25 on 585a105, SDK 8.0.428 and 10.0.405, both modes: the lock beside a
`.proj` keeps the upstream hash and its fresh restore fails NU1403 on
Newtonsoft.Json; an F# project's fresh restore fails NU1403 on FSharp.Core
(the scan's `*` mapping cuts off `<sdk>/FSharp/library-packs`); `addsrc`
fails NU1101 on Inhouse.Lib; `csproj` and `fsoff` are clean. By hand, a
`nuget.config` that only maps `*` to nuget.org gives the F# failure with
no socket-patch in the picture.

A row takes about 10 seconds once the suite is built (two minutes the
first time, two seconds after an append).
