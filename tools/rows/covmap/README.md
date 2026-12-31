# covmap: what the default test suites execute

No entry before 12-31 07Z had measured which production lines the tests run. CI makes an LCOV
artifact (`coverage-lcov`, nightly on `main`), but its storage host is refused by this sandbox's
network policy, so the map is made here.

- `run.sh <repo> <work>`: builds the CLI's 223 test executables and the core unit tests with
  `-C instrument-coverage`, runs each once (`../onecpu/runone.sh`, unpinned; profiles merged per
  binary with `%8m`), and exports `all.lcov` (production files) and `tests.lcov` (test files).
  About 35 minutes. It rebuilds the repo's `target/` and needs `rustup component add
  llvm-tools-preview` (the system's llvm-cov is older than rustc's LLVM).
- `uncov.py <lcov> [path...]`: per production file the unexecuted lines and functions (in-file
  test modules left out); with a path, each run of unexecuted lines.
- `uncov_grep.py <lcov> <regex> [path regex]`: the unexecuted production lines whose text
  matches, e.g. `'Err\(_\)\s*=>|unwrap_or_default\(\)|let _ ='` or `'(?i)offline'`.
- `earlyret.py <tests.lcov> <all.lcov>`: test functions that were entered and left at least half
  of their body unexecuted: a test that returned early and reported `ok`.

12-31 on 585a105 (root, a debug build, no `--ignored` suite): 229,733 production lines, 12,060
unexecuted (5.25%). Core `patch/apply.rs` 136 of 1,698, `patch/rollback.rs` 61 of 647,
`vex/verify.rs` 7 of 525, `vex/build.rs` 2 of 210; CLI `commands/apply.rs` 158 of 4,033,
`rollback.rs` 120 of 3,174, `vex.rs` 47 of 1,905, `remove.rs` 77 of 1,467. `earlyret.py`: 92
tests return early here (root, a missing Yarn 4 or old cargo, a file system that does not fold
case).

Caveats:
- Root hides code: `restore` of core `utils/group_commit.rs` reads as unexecuted because its
  tests skip as root. Read a gap against the skip list before believing it.
- `self_update_failures_e2e` and `update` crawl under instrumentation (the instrumented binary
  is 211 MB; `self_update_e2e` took 400 s); both were stopped after 7 minutes, so the update
  paths read lower than they are.
- A child started with a cleared environment writes `default_*.profraw` into its cwd
  (`crates/socket-patch-cli`); `run.sh` deletes them. Check `git status` after a run.
- `llvm-cov export` over 224 objects takes two minutes a pass.
