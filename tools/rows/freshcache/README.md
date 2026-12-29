# freshcache: a jar patched in place, on a machine whose caches are cold

Rows for #3129 and for the 12-29 11Z entry. `../fmtcopy/cargoclone.sh` asked
what a fresh machine can do with a crate patched in the registry cache;
these ask it for the Maven ecosystem, where the jar may sit in `~/.m2`, in
Gradle's module cache or in the Coursier cache, and the build reads one of
them.

- `mvnclone.sh <new-work-dir> <cli>`: real Maven, `javax.inject:javax.inject:1`.
  Machine A takes a patch with a real `scan --mode agent --yes`
  (`../fmtcopy/goapi.py` with `GOAPI_AFTER=<jar>`: the patched jar is the
  jar plus one member, `addmember.py`) and commits `.socket/`. Machine B is
  a clone with an empty home: the checks, `apply`, the scan and `vex`
  before any mvn command, the build, the same again, the other order on a
  second clone, a newer patch. Each `mvn compile` line names the jar real
  Maven puts on the classpath.
- `gradlem2.sh <cli> <new-work-dir> [central-first local-first]`: real
  Gradle, the jar in `~/.m2` alone (real Maven fetched it), a cold Gradle
  cache, `mavenLocal()` declared after or before `mavenCentral()`. An
  offline record (`../mvnlayout/stagejar.py`), `apply`, `apply --check`
  and `vex` before any build, the first online build, the check and `vex`
  again, `apply` again, the next build. `EMBED=1`: `apply --vex` in place
  of the plain apply, and the `--json` warnings of the check, `vex` and
  `apply`.
- `sbtm2.sh <cli> <new-work-dir> <sbt-launch.jar> [plain mavenlocal
  local-first]`: the same for sbt (Java-only build). `plain` declares no
  `Resolver.mavenLocal`. The launcher is
  `repo1.maven.org/maven2/org/scala-sbt/sbt-launch/<v>/sbt-launch-<v>.jar`
  (`SBTV`, default 1.10.7); run it with `java -jar`, without the wrapper
  script's `-batch`. `SEED=<an earlier row's cs>` copies sbt's own
  artifacts into the row's Coursier cache (javax.inject left out): Maven
  Central answers 429 to the burst of a cold sbt load, and a row whose
  `sbt<n>.log` holds a 429 printed no classpath. `repo.scala-sbt.org` and
  `repo.typesafe.com` are refused by the sandbox; sbt falls through to
  Central.
- `scratch_gradle_m2.rs`, `scratch_sbt_m2.rs`: fixture rows, appended to
  `crates/socket-patch-cli/tests/gradle_agent_cli.rs` and
  `tests/e2e_sbt/agent.rs` (never committed): `cargo test -p
  socket-patch-cli --test gradle_agent_cli scratch_m2_rows -- --ignored
  --nocapture`, `--test e2e_sbt zz_scratch_sbt_m2_rows`. Each state of the
  `~/.m2` copy (pristine, patched, absent) against the tool's own cache
  (cold, pristine, patched): `apply --check`, `vex`, `apply`, both again.

## On 585a105

| Row | Result |
|---|---|
| Maven clone before any mvn command | `apply --check` exit 0 (0 checked; 1 not installed, skipped); `apply` exit 1 "matched no installed package"; scan: "No packages found. Run your package manager's install first."; `vex` exit 1 |
| Maven clone after `mvn compile` | check exit 1 (not applied); the scan applies; check exit 0; the build reads the patched jar; `vex` 1 statement; build-then-apply the same; a newer patch updates |
| Gradle, `mavenCentral(); mavenLocal()`, `~/.m2` only | `apply` exit 0 with `gradle_m2_may_be_unconsumed`; check in sync, `vex` and `apply --vex` `not_affected`, no warning; the first build reads Central's jar, upstream; then check exit 1, `vex` withheld; `apply` again patches the Gradle copy (#3129) |
| Gradle, `mavenLocal(); mavenCentral()` | the build reads the `~/.m2` jar, patched; the statement is true |
| sbt, no `Resolver.mavenLocal`, `~/.m2` only | `apply` "1 of 1 targeted patch applied", no warning; check in sync; `vex` `not_affected`; the first resolve reads the Coursier copy from Central, upstream; then check exit 1, `vex` withheld (#3129) |
| sbt, `resolvers += Resolver.mavenLocal`, or mavenLocal first | the build reads the `~/.m2` jar, patched |
| Fixture rows, 8 Gradle and 5 sbt states | `apply`, the check and `vex` agree in every state; Gradle without `mavenLocal()` refuses an `~/.m2`-only copy (`gradle_build_ignores_m2`), sbt patches it |

The Cargo row of `../fmtcopy/cargoclone.sh` again: before `cargo fetch`
the check exits 0 ("0 patches checked; 1 patch not installed, skipped")
where `apply` exits 1 and names `cargo fetch`. The contract's `--check`
row says a patch with no installed copy is skipped, and
`tests/apply/stale_patch_skip.rs` pins that exit 0 right after an `apply`
that exits 1; the check's event detail does not carry the `cargo fetch`
remedy `apply`'s has. Read `cargoclone.sh` with `N=12`: its default of six
lines hides the `content_mismatch_overwritten` warning of the update row,
which the contract's stored-blob paragraph describes.

Not run: Mill, scala-cli, an Ivy-resolving sbt; `scan --mode agent` over
the `~/.m2`-only states; NuGet's global packages folder on a fresh
machine; a Gradle build with `mavenLocal()` in an init script.
