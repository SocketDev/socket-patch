# Lock entries Gradle keeps and no longer reads

#3118 (entry 12-28 07Z). Gradle keeps the lock state of a configuration
it no longer resolves: a re-lock rewrites the entries of the
configurations it resolves and leaves the rest. Two places hold such an
entry: `gradle.lockfile` (a configuration removed from the build) and
the per-configuration files of Gradle 6 and earlier,
`gradle/dependency-locks/<conf>.lockfile` (a removed configuration, and
the ones Gradle 5 locked and later releases don't: `default`, `compile`,
`runtime`, …). Gradle 7 and later still read a per-configuration file
for a configuration `gradle.lockfile` does not hold.

- `realgradle.sh <work-dir>`: no socket-patch. Real Gradle 5.6.4, 6.9.4
  and 7.6.4 from their Docker images (`dockerd`; `gradle:<v>-jdk11`) and
  the Gradle on `PATH`. Prints the lock files Gradle 5 writes, what a
  bump and a re-lock under each later Gradle leaves of them, and what a
  re-lock leaves of a removed configuration's entry.
- `legacy_locks.rs`: four scratch tests for the end of
  `crates/socket-patch-cli/tests/e2e_redirect_gradle_build.rs` (never
  commit them; `git checkout` the file after). They print rows and
  assert nothing about socket-patch. Run with

  ```
  cargo test -p socket-patch-cli --test e2e_redirect_gradle_build -- \
    --ignored gradle_hosted_scratch --nocapture --test-threads=1
  ```

  - `gradle_hosted_scratch_removed_configuration`: a configuration
    locked in `gradle.lockfile`, removed and re-locked; hosted and
    vendored: the scan or `vendor`, `vex --offline`, the remedy, again,
    then with the line deleted.
  - `gradle_hosted_scratch_orphan_legacy_locks`: the fourteen files of
    Gradle 5 (written by hand; `realgradle.sh` shows the real ones are
    the same), a bump and a re-lock, the hosted scan, the remedy, the
    scan, the scan with the leftover file deleted.
  - `gradle_hosted_scratch_unread_locks`: `vendored / orphan`, and
    `hosted / off` and `vendored / off` (a `gradle.lockfile` left after
    `dependencyLocking` was removed).
  - `gradle_hosted_scratch_legacy_locks`: hosted mode over `all-legacy`
    (no `gradle.lockfile`), `mixed` (one configuration in
    `gradle.lockfile`), `migrate-after` (Gradle re-locks after the scan)
    and `stale` (a per-configuration file of a configuration
    `gradle.lockfile` holds too, then the remedy).

  Use `--test-threads=1`: with more, the rows of two tests interleave.

On 585a105 with Gradle 8.14.9: `all-legacy`, `mixed` and `migrate-after`
are clean. `stale` and both `off` rows are refused or degraded, and the
re-lock clears them. The removed-configuration and orphan rows are
#3118: the re-lock changes nothing, hosted refuses again, vendored stays
degraded with `vex` at exit 1 while the build runs the patched class.
Deleting the line (or the file, hosted) clears it.

The harness needs a host JDK the Gradle under test runs on: 21 here, so
Gradle 8 only. Gradle 5 to 7 run in Docker, without socket-patch.
