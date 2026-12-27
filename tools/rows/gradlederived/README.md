# gradlederived: the remedy `vex` names for a copy Gradle derived

Rows for #3111. `vex` withholds a Maven statement while a copy a build
may load does not carry the patch (`vex_gradle_unpatched_copy`) and
names "run `socket-patch apply`, or `gradle --stop` and clear Gradle's
derived caches" for every such copy. `apply` patches a cache copy
(`files-2.1`, `~/.m2`, Ivy). It never writes a copy Gradle derived from
the jar (`caches/transforms-*`, `caches/jars-*`,
`caches/<version>/transforms`): over one it exits 1
(`gradle_transform_copy_stale`) or exits 0 with a warning
(`gradle_transform_copy_unverified`), and the statement stays withheld.

- `rows.patch`: prints for two ignored real-Gradle tests of
  `tests/e2e_gradle_agent_build.rs` (never committed). `git apply` it,
  then
  `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1 cargo test -p socket-patch-cli
  --test e2e_gradle_agent_build -- --ignored
  gradle_agent_cache_semantics_canaries --nocapture` (and
  `gradle_agent_refresh_vex_matches_disk`), and read the `ROW` lines.
- The planted rows are the test in the patch beside the 12-27 19Z entry
  (`vex_names_a_remedy_that_works_for_each_kind_of_unpatched_copy`).

12-27 19Z, `main` 585a105, Gradle 8.14.9, JDK 21: a buildscript
dependency instrumented before the patch leaves
`caches/8.14.9/transforms/<hash>/transformed/instrumented/instrumented-<jar>`.
`apply` exits 0 with `gradle_transform_copy_unverified`; `vex` withholds
the jar's statement and names `apply` first; `apply` again exits 0 and
changes nothing; the next build runs the patched class; `vex` still
withholds. Clearing the derived caches and building leads to the
statement.

The refresh rows are clean: `--refresh-dependencies` keeps the patched
jar there (`keep`), `apply` after it has nothing to do, `vex` attests,
`rollback` restores the jar and the build consumes the original.
