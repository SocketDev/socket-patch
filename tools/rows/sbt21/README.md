# sbt21: the real-sbt suites on a release CI does not run

`formats/sbt/build.rs` calls sbt 2.1 "the first release line not yet
probed (warned, still wired)". These files run the repository's two
real-sbt suites on any sbt release, here, and hold the rows of #3142.

## The runner

- The launcher is one jar:
  `repo1.maven.org/maven2/org/scala-sbt/sbt-launch/1.13.0/sbt-launch-1.13.0.jar`
  (it boots whatever `project/build.properties` names, 2.1.4 included).
- `sbt-standin.sh` goes to `<dir>/bin/sbt`, the jar to
  `<dir>/sbt-launch.jar`. The suites scrub `JAVA_TOOL_OPTIONS`, so write
  the session's flags to `<dir>/jvm.args`, one a line:
  `printf '%s\n' $JAVA_TOOL_OPTIONS $_JAVA_OPTIONS > <dir>/jvm.args`.
- Maven Central throttles a cold sbt load here ("Your ip has exceeded rate
  limits"). `<dir>/mirror.properties` with
  `central.from=https://repo1.maven.org/maven2` and
  `central.to=https://maven-central.storage-download.googleapis.com/maven2`
  sends Coursier to Central's Google-hosted mirror.
- A seed per release: `PATH=<dir>/bin:$PATH scripts/sbt-warm-seed.sh <v>
  <seed>` (26 s cold for 2.1.4). Two seeds merge with `cp -al` and
  `cp -aln`.
- `run.sh <repo> <sbt.version> <seed> <dir>/bin/sbt <log> <suite>
  [filter and flags]` after `cargo test -p socket-patch-cli --test
  e2e_sbt_build --test e2e_sbt_vendor_build --no-run`. `THREADS=2`.
- **The vendored suite looks for a jar under `https/repo1.maven.org/` in
  the Coursier cache**, so a mirrored run fails in the harness ("is not in
  the sbt caches"). Warm `commons-text:1.10.0` into the seed through the
  mirror (a three-line project, `sbt update` with `COURSIER_CACHE` on the
  seed), copy the seed with `cp -al`, rename
  `coursier/v1/https/maven-central.storage-download.googleapis.com` to
  `repo1.maven.org` in the copy, and run with a stand-in directory that
  has no `mirror.properties`.

## The scratch tests (never committed)

- `scratch_upgrade.rs` and `scratch_stale.rs` are appended to
  `tests/e2e_sbt_build.rs`; `run.sh … e2e_sbt_build zz_scratch_ --nocapture`
  with a seed that holds both releases, `SOCKET_PATCH_SBT_E2E_VERSION` the
  first one and `SCRATCH_SBT_TO` the second (the same release: the
  control). They print `ROW` lines.
- `scratch_evidence_unit.rs` is appended to core
  `formats/sbt/evidence.rs`; `SCRATCH_SBT20_RECORD` and
  `SCRATCH_SBT21_RECORD` name the `update/update_cache/output` file each
  release wrote for one tiny project (`crossPaths := false`, one
  dependency, `sbt update`).

## On 585a105 (12-30 15Z)

| | sbt 2.0.9 | sbt 2.1.4 |
|---|---|---|
| `e2e_sbt_build`, 14 real-sbt tests | 14 pass (264 s) | 3 pass, 11 fail (94 s) |
| `e2e_sbt_vendor_build`, 8 real-sbt tests | 8 pass (190 s) | 1 passes, 7 fail (137 s) |

sbt 2.1.0 and 2.1.4 write the record as gzip in a new shape; 2.0.9 and
2.0.12 write plain JSON. The reader skips what does not start with `{`.
A build moved from 2.0.9 to 2.1.4 keeps the old record beside the new one
when the `scala-*` directory changes, and a hosted pin is then judged on
the old one: #3142. A pin made under 2.0.9 keeps working on 2.1.4 (the
generated file loads, `vex` attests, `rollback` undoes it).
