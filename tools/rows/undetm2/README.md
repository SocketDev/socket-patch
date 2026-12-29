# undetm2: a Maven local repository the CLI declines to guess at

Rows for #3131 and for the 12-29 15Z entry. A `.mvn/maven.config` of one
line, `-Dmaven.repo.local=.m2/repo -B -ntp`, names `<proj>/.m2/repo` to
Maven before 3.9 and `<proj>/.m2/repo -B -ntp` to Maven 3.9 and later.
With both directories present and no Maven Wrapper the CLI reads neither
(`maven_local_repository_undetermined`). `scan` and `apply` say so; the
check, `vex`, `rollback` and `remove` report the package as not
installed.

Every script sources `../mvnlayout/common.sh` (real Maven, a home per
row, `stagejar.py` for the offline record):

```
export ROWS=<scratch dir> SP=<socket-patch binary>
ORDER=both-first  ./row.sh bothfirst    # both directories before any apply: apply, the check, vex, plain and --json
ORDER=apply-first ./row.sh applyfirst   # the control (one directory), then the second appears over a patched jar
./undo.sh u-rollback rollback           # the jar patched, the second directory, then rollback (also: remove, list)
./undojson.sh uj rollback               # the same, the first run under --json; the blobs left
CONTROL=env ./undojson.sh ujc rollback  # the control: MAVEN_REPO_LOCAL names the repository the build uses
./gradledrop.sh <cli> <new dir> "<a row>/proj/.m2/repo -B -ntp/javax/inject/javax.inject/1"
```

- `gradledrop.sh` is the Gradle twin, with no Gradle run: a build that
  declares `mavenLocal()`, the `~/.m2` copy patched, then `mavenLocal()`
  removed. `apply` refuses (`gradle_build_ignores_m2`; a plain run
  prints no reason, #3044), the check and `vex` read "not installed",
  and `rollback` and `remove` both restore the `~/.m2` copy. Clean.
- The scan rows were by hand: `../emptyapi.py <port> <log>`, then `scan
  --mode agent|hosted --yes [--json] --ecosystems maven --api-url
  http://127.0.0.1:<port> --api-token tok --org o` in a copy of the
  `bothfirst` row. Keep stderr apart from the `--json` output: the
  token warning is on stderr.
- The red test is `entries/refactor/20261229T151300Z.patch` (one test in
  `tests/maven_sidecar_cli.rs`, four commands).

Lessons kept here because the register has no room:

- A warning that explains why a copy was not looked for is a lead for
  every command that reports "not installed": the check, `vex`, each
  undo. Grep the warning's code, list the commands that call the lookup
  it comes from, and run the ones without it.
- For an undo, run the control with the remedy the other command names
  (here `MAVEN_REPO_LOCAL`): if the undo then restores the copy, the
  missing message is what stood between the user and the restore.
