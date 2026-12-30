# A NuGet feed named outside the project, through a hosted scan and its undo

`user_feed_undo.rs`: append to
`crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs` (it uses the
suite's `Dotnet`, `Sandbox` and `Backend`), run it, take it out again.

```
SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
<test binary> scratch_user_config_feed_undo --ignored --nocapture      (from crates/socket-patch-cli)
```

Six rows by where a second source, `corp`, is declared: nowhere, the
project's `nuget.config` (alone, or beside nuget.org), the user's
`NuGet.Config` (alone, or beside nuget.org), and the user's with a project
config that names nuget.org. `corp` is a folder feed holding its own build
of Newtonsoft.Json 13.0.3 (README.md differs, so the content hash does).
Per row: a real restore (whose hash the lock takes), the hosted scan, the
config it writes, the undo, the lock's hash afterwards, and a locked
restore on a cold packages folder of the files before the scan and after
the undo. The CLI runs with the row's `HOME` and `DOTNET_CLI_HOME`, so it
reads the user config the SDK reads.

- `USER_ROWS=a,b` picks rows by label.
- `USER_UNDO="remove pkg:nuget/Newtonsoft.Json@13.0.3 --yes"` replaces the
  undo (default `rollback --yes`).
- `USER_CORP=same` makes `corp` a faithful proxy: it holds nuget.org's own
  package.

Entry 12-30 03Z, SDK 10.0.405, 585a105: a feed in the project's config is
refused (`hosted_restore_refused`); a feed in the user's config is not
read, the undo exits 0 with nuget.org's hash, and the locked restore
fails NU1403. With `USER_CORP=same` the user rows come back byte for byte.
In the comment on #2475.

The folder feed answers before nuget.org, so the two-source rows always
lock corp's build; over HTTP they depend on which source answers first.
The SDK: `../nugetundo/README.md`.
