# .NET projects a hosted or vendored NuGet scan does not account for, by directory and by config (#3095, #2755's comment; entry 12-25 19Z)

`skipped_dirs.rs` is `../nugetproj/other_project_type.rs` with three
additions. Append it to
`crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`, build with
`--no-run`, run `<test binary>
scratch_project_in_a_directory_the_walk_skips --ignored --nocapture` from
`crates/socket-patch-cli`, then `git checkout -- crates`.

- `PROJ_DIRS=src/Tools,packages/Lib,.build,bin/Tools,node_modules/rnw/Lib`
  (with `PROJ_KINDS=csproj`): the directory of the second project. The
  project walk of both modes never enters `bin`, `obj`, `packages`,
  `node_modules` or a dot directory.
- `PROJ_UNDO="rollback"` (or `"vendor --revert"`): after the rows, the
  remedy (`--force-evaluate`) in each project of the scanned repository
  whose lock kept the upstream hash, the undo, and a fresh copy again.
- `PROJ_KINDS=cfgfile,cfgprops`: `RestoreConfigFile` in the second project,
  or in a root `Directory.Build.props`, naming `feed/alt.config`.

12-25 on 585a105, SDK 8.0.428 (the `packages/Lib` and `.build` rows on
10.0.405 too): the lock in a skipped directory keeps the upstream hash and
its fresh restore fails NU1403; after the remedy and the undo it holds the
patched hash and fails NU1403 again. With `RestoreConfigFile` the scan pins
a lock the wired config does not govern: NU1403 for that project, or for
every project when the property is in `Directory.Build.props`.

A row takes about 10 seconds once the suite is built.
