# NuGet: a policy or a folder that keeps the patched package out (#3007)

Scratch tests to append to the repository's suite
`crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (they use the
suite's `Dotnet`, `Sandbox`, `Backend`, `socket_patch` and `vex_in`), run,
and take out again. The SDK on the host: see `../nugetprops/README.md`.

- `rows.rs` (`scratch_signed_rows`): a `nuget.config` with
  `signatureValidationMode=require` and nuget.org's three repository
  certificates under `<trustedSigners>` (`dotnet nuget trust source
  nuget.org --configfile <file>` writes them; `trust repository` fails on
  SDK 8.0.428). Five rows: vendored and hosted with and without the
  policy, agent with it. Per row: the scan, a cold `dotnet restore` and one
  with `--locked-mode`, `vendor --check`, `list`, `rollback`, a cold
  restore again. The agent row restores into a second folder before its
  undo, so its `rollback` line reads that folder (`obj/project.assets.json`)
  and says nothing about the patched one.
- `fallback.rs` (`scratch_fallback_rows`): a `<fallbackPackageFolders>`
  entry that already holds the upstream release. Five rows: vendored and
  hosted with and without a lock, agent. Per row: which folder the restore
  resolves the package from and what bytes it holds, the scan and its
  stale-copy and lockless notes, a cold restore, `vex`, `rollback`.

Entry 12-20 09Z, SDK 8.0.428 on Linux:

- Under `require`, vendored and hosted scans exit 0 with `success` and the
  Socket source wired, and every restore fails NU3004 ("this package is
  unsigned"); `rollback` gives a project that restores again. Agent mode
  is not affected. The red test is the `.patch` beside that entry.
- The fallback folder is handled. Both scans find the fallback copy
  through `packageFolders` and name its directory in
  `…_nuget_stale_global_package`. With a lock the restore fails NU1403, as
  that note says. Without one it keeps the upstream bytes: hosted `vex`
  attests nothing (`patched_ref_unattributable`), vendored `vex` attests
  the committed artifact with `vendored_tree_out_of_sync`. The note calls
  the folder "NuGet's global packages folder" and offers `dotnet nuget
  locals global-packages --clear`, which does not empty a fallback folder
  (read, not run). Agent mode patches the fallback copy; after `obj/` is
  removed the next restore downloads the release into the packages folder
  and reads that copy, and `vex` then says `not_applied`.
