# A second project on the machine that patched a NuGet package (#3090; entry 12-25 09Z)

A hosted or vendored NuGet patch keeps the upstream id and version, and
NuGet's global packages folder holds one copy per id and version for the
whole machine. These rows ask what the machine's other projects do once
the patched project has restored.

- `second_project.rs`: append to
  `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (it uses the
  suite's `Dotnet`, `Sandbox` and `Backend`), build with `--no-run`, run
  `<test binary> scratch_second_project_on_the_machine --ignored
  --nocapture` from `crates/socket-patch-cli`, then `git checkout --
  crates`. One folder, three projects on Newtonsoft.Json 13.0.3: A is
  scanned, B (a lock) and C (no lock) never are. `SHARED_ROWS=hosted` or
  `vendored` picks a mode; `SHARED_KEEP=<dir>` keeps each restore's output.
- `own_folder.rs`: the same suite, `scratch_patched_project_with_its_own_folder`.
  A sets `globalPackagesFolder` in its `nuget.config`; the machine's folder
  is the default one under a scratch `HOME` (no `NUGET_PACKAGES`, which
  would outrank the setting).
- The SDK: `../nugetundo/README.md` (dockerd, the `sdk:8.0` image, `docker
  cp` of `/usr/share/dotnet`), then `SOCKET_PATCH_DOTNET=<dir>/dotnet
  SOCKET_PATCH_DOTNET_E2E_REQUIRED=1`. The test crate alone rebuilds in two
  seconds after an append.
- `bun_two.sh <work-dir> <cli> <hapi.py>`: the same question for Bun's
  install cache.

12-25 on 585a105, SDK 8.0.428, both modes: after A follows the scan's
remedy and restores, B fails NU1403 on a plain, a `--locked-mode` and a
`--force` restore and from a new clone; C restores the patched package;
`--force-evaluate` in a copy of B writes the patched hash into its lock,
which fails NU1403 on a cold folder; after B deletes the directory and
restores, A fails NU1403 and its scan asks for the deletion again. With
A's own folder, the machine's folder stays upstream, B's three restores
exit 0, A's second scan is clean and `vex` attests. Bun 1.4.5 is clean:
the hosted pin is a tarball resolution, cached as `@T@sha512-…` beside
the registry's `ms@2.1.3@@@1`.
