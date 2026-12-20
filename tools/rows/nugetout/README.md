# NuGet build output after an agent-mode patch, and what `vex` says

Agent mode patches a NuGet package where NuGet restored it. A .NET
application loads the copy a build put under `bin/` or a publish
directory. `apply` and `rollback` warn about such copies
(`nuget_stale_output_copies`, #2198, PR #2416); `vex` does not look
(#2999, a decision).

- `laid.sh <work-dir> <cli>`: a hand-laid restore, the layout of the
  repository's suite `tests/apply/nuget_output_and_signing.rs`, no SDK.
  `apply`, `apply --check` and `vex` while `bin/` holds the original file
  and after it holds the patched one, then `apply --vex` in one run.
- `real.sh <work-dir> <cli>`: the same with the real .NET SDK 8 in Docker
  (`dockerd > log 2>&1 &`, `docker pull mcr.microsoft.com/dotnet/sdk:8.0`;
  every run is `--network none` with the work directory mounted at its own
  path). A library packed into a folder feed, an application built and
  published before the patch, and what it prints at each step.
- `stage_file.py <root> <uuid> <purl> <key> <installed file> <patched
  file>`: one offline agent record whose patched file is a given file
  (`../stage.py` appends text; this takes a purl with a qualifier and a
  binary).

12-20 01Z: with three copies under `bin/` and `publish/` holding the
unpatched file, `apply` warns, `apply --check` is in sync and `vex` exits 0
with `not_affected`. `dotnet build` refreshes the Debug output alone.
