# mvnlayout: where real Maven keeps a jar, and where agent mode patches it

Rows for #3006 (the split local repository) and #2312 (which repository). Each row is one
project (`pom.xml`: `javax.inject:javax.inject:1`) and one home directory, real Maven from
Central, and an offline agent record whose patched jar adds one member, `SOCKET_PATCHED.txt`.
A row prints the jar the build reads, what `apply`, `apply --check` and `vex` say, and which
copies hold the marker.

```
export ROWS=<scratch dir> SP=<socket-patch binary>
./row.sh control no none                 # the flat layout: the build's jar is patched
./row.sh split-stale yes config          # split in .mvn/maven.config, an earlier copy at the root
./row.sh split-fresh no config           # no earlier copy: exit 1, "matched no installed package"
./row.sh split-opts yes opts             # MAVEN_OPTS; also `args` (MAVEN_ARGS) and `jvm` (.mvn/jvm.config)
./row.sh split-repoid yes config -Daether.enhancedLocalRepository.splitRemoteRepository=true
./row.sh split-prefix yes config -Daether.enhancedLocalRepository.remotePrefix=remote
./tailrow.sh tail                        # the jar only in a -Dmaven.repo.local.tail repository
./jvmrow.sh jvm jvm.config               # -Dmaven.repo.local in .mvn/jvm.config (#2312, state 4)
./jvmrow.sh jvmhome jvm.config home      # -Duser.home in .mvn/jvm.config (#2312, state 5)
./jvmrow.sh ctl maven.config             # the control: read correctly
```

- `stagejar.py <project> <purl> <jar> [uuid]` stages the record (`.socket/manifest.json`, blobs)
  from the installed jar, so `apply`, `vex` and `rollback` run with `--offline`.
- `common.sh` holds the helpers. Maven takes `user.home` from the JVM, not `$HOME`: every Maven
  run here passes `-Duser.home` in `MAVEN_OPTS`, or it resolves into the account's real `~/.m2`.
- Which repository Maven uses, without a build: `mvn -q -B help:evaluate
  -Dexpression=settings.localRepository -DforceStdout`.
- The vendored twin needs the suite's stand-in for the patch service: a scratch test in
  `tests/e2e_vendor_maven_build.rs` that writes the split line into `.mvn/maven.config` before
  `mvn.copy_dependencies` and calls the file's `socket(&proj, &m2, &["vendor", …])`.
