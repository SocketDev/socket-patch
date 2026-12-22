# A Gradle subproject that is its own checkout, below the build's root

#3043. `outer/settings.gradle` holds the repositories and `include 'repo'`;
`outer/repo/build.gradle` holds `javax.inject:javax.inject:1` and the agent
record (`../mvnlayout/stagejar.py`). The rows differ only in where `.git`
is. Real Gradle 8.14.3 and, once, real Maven for the jar (`<work>/warm`).

- `row.sh <cli> <work> [nogit git-outer git-repo git-repo-own]`: the root's
  settings add `mavenLocal()`. Prints the jar the build reads, `apply`,
  `apply --check`, `vex`, the build's jar again and each copy's state.
  `BOTH=1` runs an online build first with `~/.m2` moved aside, so
  Gradle's own cache holds a copy too.
- `verify.sh <cli> <work> [git-outer git-repo]`: the root verifies its
  dependencies (`gradle --write-verification-metadata sha256`). Prints the
  build before, `apply`, the build after.

Gradle's JVM takes `user.home` from the account, not `$HOME`: the build is
told the row's `~/.m2/repository` with `-Dmaven.repo.local`, the default
path for the row's `HOME`, which is what socket-patch reads.

On 585a105, `git-repo` (the subproject is the checkout):
- `verify.sh`: `apply` exits 0 `success`, and the build fails "Dependency
  verification failed"; `git-outer` refuses
  (`gradle_verification_metadata_present`) and the build stays green.
- `row.sh`: `apply` exits 1 `gradle_build_ignores_m2` ("which this Gradle
  build never reads"), `apply --check` exits 0 with the patch "not
  installed, skipped", and the build reads the unpatched `~/.m2` jar.
- `BOTH=1 row.sh`: `apply` exits 0, `apply --check` is in sync, `vex` says
  `not_affected`, and the build reads the unpatched `~/.m2` jar.

The red tests and the fix are in `entries/refactor/20261222T074519Z.patch`: with
the fix every row matches `git-outer`. The silent refusal the first
`row.sh` row showed is #3044 (`20261222T074519Z.3044.patch`).
