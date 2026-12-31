# onecpu: socket-patch on a machine with one CPU

No entry before 12-31 05Z had run on fewer CPUs than the sandbox has (four). Under
`taskset -c <n>` `available_parallelism` is 1, so `#[tokio::main]` builds one worker thread, the
walk pool one thread and libtest one test thread: the shape of a small CI runner.

- `onecpu.py <work> <bench> <cli> <pm>...`: a hosted bench fixture in three copies, `ctl` (as
  started), `one` (`taskset -c 0`) and `slow` (the same with `HOGS` busy loops on that CPU,
  default 8); after each of eight steps the exit code, the JSON status, summary and codes, and a
  digest of every file are compared with `ctl`. `SCALE` is the bench's scale (default 0.1; the
  rows of the entry ran at 1). A step past `STEP_TIMEOUT` seconds is reported as TIMEOUT.
  From `../winrows/winfold.py`.
- `onerows.sh <cli> <work> <port>`: one real npm project (`<work>/seed`, `../hapi.py` on
  `<port>`) per mode, the scan, `npm ci`, `vex`, `list`, `apply --check`, a rescan and
  `rollback`, as `ctl`, `one` and `slow`. From `../winrows/winrows.sh`.
- `runone.sh <repo> <build log> <out dir> [test-binary args]`: `../svcmut/runall.sh` with every
  test executable under `taskset -c <lane>`, `LANES` at once (default 4), so the test binary and
  each socket-patch it starts see one CPU. `PIN=0` is the unpinned control. Pass `--ignored` (and
  a build log cut down to the suites wanted) for the real-tool suites.
- `peak.py <bench> <cli> <work> <pm>...`: the most threads and the peak resident memory of a
  full-size hosted `scan`, `vex` and `rollback` (`/proc/<pid>/status`, sampled every 2 ms).
- `stall-loop.sh <repo> <test executable> <n> <cpu | free>`: one test executable n times with
  25 s each; counts the runs killed.

12-31 05Z on 585a105 (a debug build, root, four CPUs):
- `onecpu.py`, 21 fixtures at scale 1: 168 steps, `one` and `slow` equal `ctl` in each (`slow`
  takes ten times as long; the longest step 8.8 s).
- `onerows.sh`: hosted and vendored, the same exits and the same patched file in all three
  kinds; agent mode ends at the stand-in's missing blobs in all three.
- `runone.sh` over the CLI's 223 test executables: 6,457 passed, 5 failed (the five that fail
  here as root in every run: three write-failure tests of `in_process_redirect`, two of
  `repair`), 570 ignored. One executable never ended: `scan_rollout_e2e` (below).
- `runone.sh ... --ignored` over 16 real-tool suites (npm, pnpm, gem, uv, PyPI, Composer,
  Cargo, `vex`): 193 passed, 37 failed. By their logs 25 need the public patch API (not
  reachable here), 10 want `SOCKET_PATCH_PNPM_E2E_VERSION`, and one is pnpm 12.30.1 against
  `pnpm12_config_dependency_with_nothing_installed_is_skipped` (it fails unpinned too, as on
  12-25). One fails pinned and passes unpinned (below).
- `peak.py`, npm, pnpm, pip, Cargo, Maven at scale 1: at most 29 threads and 106 MiB.

Two differences, both on the test side:
- **`scan_rollout_e2e` stalls in a teardown.** `stall-loop.sh`: 8 of 20 pinned runs never end,
  0 of 20 unpinned; a run that ends takes 3 s. Always in
  `vendored_upgrade_without_a_served_artifact_keeps_the_vendored_patch`. No socket-patch
  process is alive; the test thread is parked in `futures_executor::local_pool::run_executor`
  under `<wiremock::MockServer as Drop>::drop` (wiremock 0.6.5 runs
  `futures::executor::block_on(self.verify())` there, on a thread that is inside the test's own
  tokio runtime), and both mock-server threads idle in `epoll_wait` (`gdb -p <pid> -batch -ex
  'thread apply all bt'`). Production code has no nested executor: `block_on(` is in test
  modules only, and both crates take `futures-util` alone.
- **`gem_hosted_registry_info_without_deps_breaks_install_like_production`**
  (`e2e_redirect_gem_build`, ignored) expects `bundle install` to refuse an index entry that
  omits the gem's dependencies. A `bundle` wrapper that keeps the inputs and adds `--verbose`
  shows the Gemfile and lock socket-patch left are the same bytes pinned and unpinned. Bundler
  4.0.18 differs: with four CPUs its worker raises `APIResponseMismatchError` (exit 5); with one
  CPU it logs the same "has corrupted API dependencies" line, installs the gem without its
  dependency and ends "Bundle complete!" (exit 0). The test scrubs `BUNDLE_*`, so `BUNDLE_JOBS`
  from outside changes nothing.

Flaky and environment-bound tests are the CI janitor's ground, so neither is filed.

Not run: the core crate's test executables pinned; the Docker suites; the JVM, vlt, sbt and
Bazel real-tool suites pinned; an unpinned control of the 35 failures read from logs; macOS and
Windows; a release build.
