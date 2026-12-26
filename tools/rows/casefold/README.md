# A case-insensitive directory on this machine (entry 12-26 13Z, #2772)

The kernel here has no `casefold` for ext4 or tmpfs, no vfat and no XFS ascii-ci (entry 12-13
17Z), but it has FUSE, and `ciopfs` folds names over any directory:

    apt-get update && apt-get install -y --no-install-recommends ciopfs
    mkdir -p <back> <mnt>
    ciopfs <back> <mnt> -o allow_other,use_ino,attr_timeout=0,entry_timeout=0
    fusermount -u <mnt>            (when done)

`use_ino` matters: without it each spelling of a name gets an inode number of its own, and
every same-file check (`same_file::is_same_file`, `os.path.samefile`) answers "two files"
where a real disk answers "one". With it: `Foo/Bar.txt` and `foo/BAR.TXT` are one inode, a
listing shows the name as created, `git init` sets `core.ignorecase=true` by its own probe,
and Go 1.27.5 takes a `Vendor/` directory for `vendor/` ("inconsistent vendoring").

What it is not: APFS or NTFS. `realpath` returns the spelling it was given (as on any Linux
mount: a container over a macOS or Windows bind mount, WSL's `/mnt/c`), where macOS and
Windows return the name on disk. A rename onto a name that differs only in case leaves the
file under the new spelling; whether APFS and NTFS do the same was not run. After a hard
link the listed spelling of the first name can change (the name is kept in an attribute of
the inode). Folding is ciopfs's own; non-ASCII names were not tried.

- `cifold.py <work> <mnt-dir> <bench> <cli> <pm>...`: per tool, the bench's hosted fixture
  (`../bench/README.md`) copied to a plain directory and to the mount, then eight steps on
  both (scan dry, wet, again, `list`, `vex`, `apply --check`, the undo dry and wet) with the
  exit code, stdout (events sorted), stderr and a digest of every file compared. `EXTRA` is a
  Python statement run on each copy first (`proj`, `root`, `pm`, `os`, `shutil`), for a
  respelled file or a directory whose name collides by case.
- `probes.py <work> <bench> <cli> <pm>...`: `strace` of eight commands per fixture; prints
  every name the CLI asked for and did not find. A name on that list whose other spelling a
  real project holds is a row for `cifold.py`.
- `scratch_casefold.rs`: copy to `crates/socket-patch-cli/tests/` (never commit it), build
  with `cargo test -p socket-patch-cli --test scratch_casefold --no-run`, run the binary from
  `crates/socket-patch-cli` with `NO_PROXY=127.0.0.1,localhost` and `TMPDIR` on the
  filesystem under test:
  - `scratch_nuget_config_spelling --ignored --exact --nocapture`: the NuGet project of
    `vendor_ecosystem_fixtures` with its config under `SCRATCH_SPELLING` (default
    `NuGet.Config`), vendored; then, with `SCRATCH_CHECKOUT=<dir>`, the project as another
    machine gets it (`SCRATCH_GIT=1`: `git init`, commit, vendor, commit, `git clone`;
    without it a copy that names the config `NuGet.Config`; `inplace`: the same directory)
    and `SCRATCH_STEPS` there (default: the check, the undo `SCRATCH_UNDO`, the check).
  - `scratch_sweep --ignored --exact --nocapture`: the ten fixtures through seven agent
    steps and eight vendored ones, one line per step with nothing of the run's paths in it:
    run it under two `TMPDIR`s and `diff` the outputs.

12-26 on 585a105: agent npm (four packages, two with capitals in their names), 21 hosted
fixtures with eight case-colliding directories, and the sweep's 170 lines are the same on
both filesystems, but for Go, where a `Vendor/` directory makes `vex` omit the module as Go
itself fails the build. `NuGet.Config`: the ledger records `nuget.config`, the file is
respelled on the mount, git keeps `NuGet.Config`, and the clone's undo exits 0 and leaves the
config naming a feed it deleted (a comment on #2772). The hosted undo's `git checkout --
nuget.config` remedy is refused by git there ("did not match any file(s) known to git").
