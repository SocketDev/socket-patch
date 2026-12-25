# What an agent-mode NuGet scan sees, by project file name and directory (#3093's comment, #3095; entry 12-25 19Z)

The NuGet crawler decides by its own list (`.csproj`, `.fsproj`, `.vbproj`)
whether `--cwd` is a .NET project and which restores form the scope of a
crawl, and its scope walk skips `bin`, `obj`, `packages`, `node_modules`
and dot directories.

- `laid.sh <work-dir> <cli> <rows-dir>`: hand-laid restores (a project
  file, `obj/project.assets.json`, one packages folder set with
  `NUGET_PACKAGES`), no SDK. Per row: `scan --json --ecosystems nuget`
  against `../emptyapi.py` (the purls its batch asks are the row's
  answer), then `apply --offline` over a record staged with `../stage.py`.
  `EXTS` (the only project at the root, by extension), `SUBEXTS` (a second
  project in `tools/`, by extension), `SUBDIRS` (a second `.csproj`, by
  directory), `MARKERS` (a root that holds only that file, the project in
  `src/App`); `KEEP=<dir>` keeps each row's output.
- `real.sh <work-dir> <cli> <rows-dir> <dotnet>`: the first rows with a
  real `dotnet restore` from nuget.org. `KINDS` picks rows (`csproj`,
  `proj`, `notargets`, `sub-csproj`, `sub-proj`, `sln-proj`); `LOCK=1`
  adds `RestorePackagesWithLockFile`; `MODE=hosted|vendored` scans in that
  mode. The SDK: `../nugetundo/README.md`.
- `stage_bin.py`: one offline agent record for a binary file.

12-25 on 585a105, SDK 8.0.428: a root whose only project is a `.proj`
(`Microsoft.NET.Sdk` or NoTargets) scans 0 packages in all three modes
("No packages found. Run your package manager's install first.") and
`apply` says `package_not_installed`, exit 1; below a `.csproj` root the
packages of a `.proj` project, or of a `.csproj` in a skipped directory,
are not asked about. A root with only `Directory.Build.props`,
`Directory.Packages.props`, `global.json` or a `.slnf` scans 0 as well,
and `dotnet restore` there says MSB1003, so the gate and the tool agree.
