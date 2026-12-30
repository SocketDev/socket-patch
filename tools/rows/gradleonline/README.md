# "One online build (`./gradlew dependencies`)" for a missing classifier jar (#3139; entry 12-30 07Z)

Vendored Gradle refuses with `classifier_unavailable` when a declared
classifier jar is in no local cache, and names `./gradlew dependencies`.
That task downloads poms and module metadata and no artifact file.

`online_build.rs`: one scratch test for the end of
`crates/socket-patch-cli/tests/e2e_vendor_gradle_build.rs` (never commit
it; `git checkout` the file after). It prints `ROW` lines and asserts
nothing about socket-patch:

```
SOCKET_PATCH_GRADLE_E2E_REQUIRED=1 cargo test -p socket-patch-cli \
  --test e2e_vendor_gradle_build -- --ignored \
  gradle_vendor_scratch_online --nocapture --test-threads=1
```

One Groovy project with `implementation` of the fixture's victim and
`testImplementation` of its `tests` classifier; a build that reads the
runtime classpath alone; `vendor --offline`; `gradle dependencies`;
`vendor --offline`; a task that reads the test classpath's files;
`vendor --offline`. After each Gradle run it lists what Gradle's cache
holds of the module.

On 585a105, Gradle 8.14.9: the refusal, the same refusal after the
printed command (the cache unchanged), `applied: 1` after the task that
reads the files.

Gradle alone (a fresh Gradle home, a main and a test dependency):
`dependencies` leaves no jar in the cache; `build` in a project with no
sources none; `assemble` with sources the main dependency's; `build` with
sources all of them.
