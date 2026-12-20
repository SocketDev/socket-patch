# NuGet: central package management, lock shapes, and a sibling on another release

Scratch tests to append to the repository's suite
`crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (they use the
suite's `Dotnet`, `Sandbox`, `Backend`, `socket_patch`, `patched_nupkg` and
`allow_http_source`), run, and take out again (`git checkout` the suite).
The SDK on the host: see `../nugetprops/README.md`.

- `rows.rs` (`scratch_cpm_rows`): a repository with `nuget.config` and
  `Directory.Packages.props` at its root and `src/App/app.csproj`. Ten
  shapes through vendored and hosted mode: the suite's plain project (the
  control), central package management with a lock, with
  `TreatWarningsAsErrors`, without a lock (both), with
  `CentralPackageTransitivePinningEnabled` (the patched package only as a
  `CentralTransitive` lock entry), with a `VersionOverride`, with a
  `GlobalPackageReference`; then two lock shapes outside central package
  management: `TargetFrameworks` (two lock sections) and
  `RuntimeIdentifiers` (three). Per row: the lock's sections and the
  entry's type, the scan, which files it changed, a cold `dotnet restore`
  and one with `--locked-mode`, the undo (`vendor --revert`, `rollback`),
  which files still differ from before the scan, a cold restore again.
  `ROWS_ONLY=<text>` runs the rows whose tag contains it, `ROWS_SHOW=1`
  prints the `nuget.config` the scan wrote. The 20 rows take 100 seconds.
- `siblings.rs` (`scratch_sibling_version_rows`): `src/App1` on the patched
  release and `src/App2` on 12.0.3 under one `nuget.config`, each with or
  without a lock, `App2` also with `TreatWarningsAsErrors` and with an
  exact `[12.0.3]`. Per row: what each restore resolved before the scan,
  the scan, then a cold restore of each project (exit, the release it
  resolves, NuGet's first warning or error). `ROWS_SHOW=1` prints the
  config, the envelope and stderr. The 12 rows take 60 seconds.

Entry 12-20 13Z, SDK 8.0.428 on Linux:

- Central package management is clean. The scan never rewrites a version,
  so `Directory.Packages.props` is not touched; the lock reader does not
  look at an entry's `type`, so `CentralTransitive` is re-pinned like
  `Direct`; the scan writes a source mapping, so NuGet's NU1507 (more than
  one source under central package management) does not appear, with or
  without `TreatWarningsAsErrors`. Every locked row restores the patched
  bytes plain and under `--locked-mode`, and the undo returns every file
  byte for byte. The lockless hosted rows end in `rollback` exit 1,
  `hosted_wiring_contested`, which the contract states for a pin with no
  lock (`redirect_pin_lockless`).
- `TargetFrameworks` and `RuntimeIdentifiers` are clean. Both lock
  sections of a multi-target project are re-pinned; the runtime sections
  (`net8.0/linux-x64`) do not hold the package.
- The sibling rows are #2579, filed on 12-08 for hosted mode: with no lock
  in the project on the other release, both modes wire the id-wide mapping
  and say `success`. The sibling then resolves the patched 13.0.3 with
  NuGet's NU1603, fails under `TreatWarningsAsErrors`, or fails NU1102
  with an exact pin. A lock in `App1` alone does not refuse; a lock in
  `App2` does (`vendor_nuget_lock_other_version`,
  `redirect_nuget_lock_other_version`). The rows are a comment on #2579.
