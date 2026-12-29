# rocache: a Gradle copy that `apply`, `apply --check` and `vex` judge by different rules

Rows for #3130 and for the 12-29 13Z entry. `apply` raises
`gradle_ro_cache_shadows` (exit 1) whenever `GRADLE_RO_DEP_CACHE` holds
a copy and names the remedy "rebuild the read-only cache from a patched
user home"; the check and `vex` hash that copy. `apply` and `vex` look
at the copies Gradle derived from a jar (`caches/transforms-*`); the
check does not.

- `rocache.sh <cli> <new-work-dir> <../mvnlayout/stagejar.py> [patched
  unpatched]`: real Gradle, `javax.inject:javax.inject:1`. Machine A
  builds once and takes an offline agent patch; the read-only cache is
  A's `caches/modules-2` without `*.lock` and `gc.properties`, copied
  after the patch (`patched`, the remedy followed) or before it
  (`unpatched`, the control). Machine B has an empty Gradle user home
  and `GRADLE_RO_DEP_CACHE`: `apply` twice, `apply --json`, the check,
  `vex`, a real `gradle --offline` build that prints the jar on its
  runtime classpath, then the three again. Add `apply --offline --vex
  <file> --vex-product pkg:generic/app@1` by hand for the embedded
  document.
- `scratch_ro_rows.rs`: fixture rows, appended to
  `crates/socket-patch-cli/tests/gradle_agent_cli.rs` (never committed;
  it defines `scratch_show` and `scratch_patched_files`, as
  `../freshcache/scratch_gradle_m2.rs` does, so append one of the two):
  `cargo test -p socket-patch-cli --test gradle_agent_cli scratch_ro
  -- --ignored --nocapture`. `scratch_ro_rows`: the read-only copy
  pristine or patched (in the hash dirs the pristine download names)
  against the user-home copy absent, pristine or patched.
  `scratch_ro_more_rows`: `rollback` and `remove` over a patched
  read-only copy; a patched hash dir beside one of other bytes; a
  patched copy in a build with `gradle/verification-metadata.xml`; a
  patched copy beside a planted `caches/transforms-4` copy of the
  pristine jar.
- `canary-check.patch`: prints for the real-Gradle canary
  (`git apply`, then `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1 cargo test -p
  socket-patch-cli --test e2e_gradle_agent_build -- --ignored
  gradle_agent_cache_semantics_canaries --nocapture`, read the `ROW`
  lines): what the check says where `vex` withholds over a real derived
  copy.

## On 585a105 (Gradle 8.14.9, JDK 21)

| Row | Result |
|---|---|
| Real Gradle, the read-only cache copied after the patch | `apply` exit 1 `gradle_ro_cache_shadows` on every run, events `[]`; `apply --vex` exit 1, no document; check in sync; `vex` `not_affected`; the offline build reads the read-only jar, patched (#3130) |
| Real Gradle, copied before the patch (control) | `apply` exit 1; check exit 1; `vex` no document; the build reads the read-only jar, upstream |
| Fixture, ro pristine; rw absent, pristine or patched | all three fail or withhold |
| Fixture, ro patched; rw absent or patched | check exit 0, `vex` 1 statement, `apply` exit 1 (#3130) |
| Fixture, ro patched; rw pristine | `apply` patches the user-home copy and exits 1; then check exit 0, `vex` 1 statement |
| `rollback` over ro patched, rw absent | exit 0, no event, no line, the record kept; the check and `vex` still pass |
| `rollback` / `remove` over ro patched, rw patched; `remove` with rw absent | the user-home copy restored, the record dropped, the read-only jar left patched, no warning (the contract: never the read-only cache) |
| A patched hash dir beside one of other bytes | `apply` exit 1 `gradle_copy_unexpected_bytes`, check exit 1 `hash_mismatch`, `vex` withholds: one answer |
| A patched copy, then `verification-metadata.xml` | `apply` exit 1 `gradle_verification_metadata_present` (no reason without `--json`: #3044); check in sync; `vex` attests |
| A patched copy beside a planted pristine `transforms-4` copy | `apply` exit 1 `gradle_transform_copy_stale`; `vex` withholds; check exit 0 "in sync" (#3130) |
| The real canary: a buildscript jar instrumented before the patch | the build runs the patched class; `vex` 1 statement, `vex_gradle_unpatched_copy`; check exit 0; `apply` again exit 0 `gradle_transform_copy_unverified` |
