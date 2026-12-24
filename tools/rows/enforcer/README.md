# A build check that reads the dependency paths, over a Maven or Gradle pin

Scratch tests for the real-tool suites (never committed to `main`). Each
prints one block per project shape: the check before the run, what the run
wrote, the check after it, and the check after the undo. Entry 12-24 17Z;
#3080, #3081.

- `maven_hosted_enforcer.rs`: for the end of the `mediation` module of
  `crates/socket-patch-cli/tests/e2e_redirect_maven_build.rs`. Drop the
  file's last `}` and append this file (it ends with that brace).
- `maven_vendored_enforcer.rs`: for the end of the `mediation` module of
  `tests/e2e_vendor_maven_build.rs`: insert it before the first `}` in
  column 0 after `mod mediation {`.
- `gradle_hosted_conflict.rs`: append to `tests/e2e_redirect_gradle_build.rs`.

```
cargo test -p socket-patch-cli --test e2e_redirect_maven_build --test e2e_vendor_maven_build --no-run
<test binary> scratch_enforcer_over_a_hosted_pin --ignored --nocapture      (from crates/socket-patch-cli)
<test binary> scratch_enforcer_over_a_vendored_pin --ignored --nocapture
<test binary> scratch_gradle_hosted_fail_on_version_conflict --ignored --nocapture
git checkout -- crates
```

The Maven probes configure maven-enforcer-plugin 3.5.0 on `validate` in the
project pom (the reactor root for the `reactor-*` shapes) and run real
Maven against the suite's fixture repository (`maven_mediation_common`:
`lib-base 1.0` depends on `victim 1.10.0`, `lib-deep 1.0` on `lib-base`,
`sibling 1.10.0` shares the group).

- `ENFORCER_SHAPES=a,b` runs only those shapes (all when unset). Hosted:
  `direct-alone`, `direct-then-path`, `path-then-direct`,
  `direct-and-deep-path`, `two-paths-no-direct`, `managed-direct-and-path`,
  `property-direct-and-path`, `reactor-module-direct-and-path`,
  `direct-and-sibling`, `reactor-module-two-paths-no-direct`. Vendored:
  `direct-alone`, `direct-then-path`, `two-paths-no-direct`,
  `property-direct-and-path`, `direct-and-sibling`,
  `reactor-module-direct-and-path`.
- `ENFORCER_CONFIG='<rule …/>'` replaces `<dependencyConvergence/>` as the
  body of `<rules>`. For #3081:
  `<requireSameVersions><dependencies><dependency>com.socketfixture.mediation</dependency></dependencies></requireSameVersions>`
  with `ENFORCER_SHAPES=direct-and-sibling`.
- `ENFORCER_RULES=requireUpperBoundDeps` (hosted probe) also runs
  `enforcer:enforce -Denforcer.rules=…` at each step.
- `PROBE_DIR=<dir>` (hosted probe) keeps each shape's poms and the scan's
  JSON.

On 585a105, Maven 3.9.11: hosted mode fails `dependencyConvergence` for
every shape that declares the victim and reaches it by another path;
vendored mode passes them all (it writes the `<dependencyManagement>` pin
beside the declaration). `requireSameVersions` fails after a pin in both
modes. Gradle 8.14.3 with `failOnVersionConflict()` builds before and after
a hosted scan in both DSLs.

Each probe takes about a minute once the suite is built; the suites build
in about two minutes after the CLI.
