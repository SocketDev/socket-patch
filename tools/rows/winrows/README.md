# winrows: main's Windows build under Wine, beside the Linux build

No entry before 12-31 03Z had run the Windows build: every "Not run" list ends with "Windows".
The sandbox can build it and run it. It is Wine, not Windows: a row here says what the
`x86_64-pc-windows-gnu` build of the commit does with Windows paths, the verbatim prefix
`canonicalize` adds, a UNC name, a second drive and the Windows venv layout. It says nothing
of NTFS, real `cmd.exe`, junctions, file locks between programs or the MSVC build.

Setup (about six minutes, entry 12-31 03Z):

    rustup target add x86_64-pc-windows-gnu
    apt-get update && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 wine64
    cargo build -p socket-patch-cli --target x86_64-pc-windows-gnu      # 2.5 min beside the Linux build
    env -i HOME=/root LC_ALL=C.UTF-8 PATH=/usr/lib/wine:/usr/bin:/bin WINEPREFIX=<dir> WINEDEBUG=-all \
        /usr/lib/wine/wine64 <socket-patch.exe> --version

Wine 9.0 as Ubuntu 24.04 packs it:
- **aborts (`free(): invalid pointer`) when `TMPDIR` is set**: start it with `env -i`;
- **needs a UTF-8 locale** to open a working directory with a non-ASCII name; without one it
  prints "could not open working directory" and starts in `C:\windows`, and every command
  then answers for an empty directory with exit 0;
- **replaces `USERPROFILE`**, so the drivers start the binary from a batch file that sets it;
- **writes under the Unix `HOME` and `XDG_*` directories it is started with**: give it its own
  `HOME`, or a fixture's home fills with its files (the first cross-drive pass lost a moved
  module cache that way and read as a finding);
- maps `Z:` to `/`, and a UNC share is a link: `<prefix>/dosdevices/unc/<server>/<share>`.

The drivers:
- `winrows.sh <linux cli> <exe> <work> <port> <prefix>`: one real npm project (`<work>/seed`,
  `../hapi.py` on `<port>`) per mode; the scan by one build, `npm ci` by real npm, then `vex`,
  `list`, `apply --check`, a rescan and `rollback` by the other build or the same.
- `winfold.py <work> <bench> <linux cli> <exe> <prefix> <pm>...` (from `../casefold/cifold.py`):
  a hosted bench fixture in four copies, `lin` (all Linux), `win` (all Windows), `wl` (Windows
  scans, Linux reads) and `lw`; after each of eight steps the exit code, the JSON status,
  summary and codes, and a digest of every file are compared with `lin`.
  `UNC='<unix dir>=\\server\share'` names the project by a UNC path for the Windows build.
  `WINVENV=1` moves the `win` copy's virtualenvs to the Windows layout (`Lib\site-packages`): a
  Windows build does not read a Linux-layout one, so without it the Python fixtures differ by
  what is "installed". `CHOME=1` moves the `win` copy's home to the prefix's `C:` drive.
- `winagent.py <work> <linux cli> <exe> <prefix> <stage.py>`: agent mode over records staged
  with `../stage.py` on an npm workspace (`<work>/seed`: a scoped package, a nested file, one
  package hoisted and nested), a pnpm project (`<work>/pseed`) and a Composer one
  (`<work>/cseed`), each laid by its tool on Linux: `apply --offline` by one build, then
  `apply --check`, `vex`, `list`, `rollback --offline` by the other or the same. `UNC` as above.
- `winpy.sh <scratch> <pm>...`: agent mode on a bench Python fixture, the Linux build on the
  fixture as built and the Windows build on a Windows-layout copy; compares the package's
  files and its dist-info after `apply` and after `rollback`.
- `winbin.py <args>`: the Windows build as a drop-in binary (same directory, arguments, exit
  code; every environment value that is a Unix path handed over as its `Z:\` name).
  `WINBIN_HOME` holds `bin/socket-patch.exe`, `wineprefix/` and `battmp/`.
- `scratch_winvendor.rs`: an ignored test to append to
  `crates/socket-patch-cli/tests/vendor_ledger_schema_e2e.rs` (never committed). For each of
  the ten vendored ecosystem fixtures and each pairing of builds: `vendor`, the tree against
  the Linux build's, `vendor --check`, `list`, `vendor --revert`, the tree against the start.
  `SCRATCH_WIN_BIN=<winbin.py> SCRATCH_OUT=<dir> <test binary> scratch_winvendor --ignored
  --exact --nocapture`, from `crates/socket-patch-cli`.

12-31 03Z on 585a105: the two builds agree everywhere but on a Hatch environment kept in the
project, which the Windows build lists twice under every `--cwd` (a comment on #2790).
The NuGet fixture's revert leaves `nuget.config` changed in every pairing, the Linux-only
one included; the suite knows it (it compares that fixture with a stored tree).

Not run: `--global`, a junction or a Windows symlink, a path past 260 characters, two
programs on one project, the printed remedies in `cmd` or PowerShell (L08), sbt, Bazel, Go
and Cargo agent mode, vendored mode under a UNC name or with the home on another drive.
