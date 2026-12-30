# The snippet's re-lock command in a multi-project build (#3118's comment; entry 12-30 07Z)

The fallback snippet of a refused Gradle dependency ends "Then re-lock the
build (`./gradlew dependencies --write-locks`)". At the root of a
multi-project build `dependencies` is the root project's task alone.

`relock_multi.rs`: one scratch test for the end of
`crates/socket-patch-cli/tests/e2e_redirect_gradle_build.rs` (never commit
it; `git checkout` the file after). It prints `ROW` lines and asserts
nothing about socket-patch:

```
SOCKET_PATCH_GRADLE_E2E_REQUIRED=1 cargo test -p socket-patch-cli \
  --test e2e_redirect_gradle_build -- --ignored \
  gradle_hosted_scratch_relock --nocapture --test-threads=1
```

Two layouts, Groovy: one project, and root + `app` with the dependency
and the lock in `app`. The dependency is refused for a declared
classifier, the grant property is set and the snippet pasted into the
declaring script. Then the build, the command as printed at the root, the
lock, the build, and for the second layout `:app:dependencies
--write-locks`.

On 585a105, Gradle 8.14.9: in the one-project build the printed command
moves the lock to the suffixed version and the build reads the patched
jar. In root + `app` it exits 0, `app/gradle.lockfile` is unchanged and
the build keeps failing (`LockOutOfDateException`); the subproject's own
re-lock clears it.
