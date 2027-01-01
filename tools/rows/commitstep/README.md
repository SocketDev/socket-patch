# commitstep: a vendored Gradle or Maven project committed as the printed step says

The vendored run's first next step is "Commit .socket/vendor/ and the
updated lockfiles". A vendored Gradle run writes its wiring to
`settings.gradle` and `.socket/gradle/`, a vendored Maven run to `pom.xml`
and `.mvn/maven.config`: none is under `.socket/vendor/`, none is a lockfile.

- `gradle.sh <work dir of ../dockerlayers/gradle.sh> <cli>`: the vendored
  project committed three ways (`.socket/vendor` and `settings.gradle`;
  `.socket/vendor` alone; `git add -A`), each cloned and built on an empty
  Gradle home, then `vendor --check --offline` and `vex --offline`.
- `mvn.sh <work dir of ../dockerlayers/mvn.sh> <cli>`: the same for Maven
  (`pom.xml` in place of `settings.gradle`), on a copy of the warm local
  repository. Behind a catch-all mirror: the same clones with
  `mvn -s mirror-settings.xml`.

01-01 05Z, `main` 585a105 (the issue filed that run): the Gradle clone of
the first commit fails every command (`Could not read script
'.socket/gradle/socket-patch.settings.gradle' as it does not exist`); the
Maven one builds the patched jar through the pom's fallback repository and
fails behind `mirrorOf *` (`Could not find artifact …:1-socket.<hex8> in
corp`). `.socket/vendor` alone builds the upstream jar in both. `vendor
--check` exits 1 in each of those clones and `vex` attests only where the
build is patched. `git add -A`: all clean. A hosted Gradle scan names every
file it wrote in its own step.

A cold Gradle run that gets 429 from Central prints "Could not find
javax.inject:javax.inject:1": run the row again before reading it.
