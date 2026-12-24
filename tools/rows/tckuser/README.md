# A project's own Maven Trusted Checksums over a hosted pin

A scratch test for the real-Maven hosted suite (never committed to `main`).
Entry 12-24 20Z; #3082, #3083.

Append `maven_user_trusted_checksums.rs` to
`crates/socket-patch-cli/tests/e2e_redirect_maven_build.rs`, then:

```
cargo test -p socket-patch-cli --test e2e_redirect_maven_build --no-run
<test binary> scratch_user_trusted_checksums_over_a_hosted_pin --ignored --nocapture   (from crates/socket-patch-cli)
git checkout -- crates
```

For each shape it warms the suite's project (`commons-text 1.10.0` from
Maven Central), writes one Trusted Checksums setup of the project's own into
`.mvn/maven.config` (or `.mvn/jvm.config`), and lets Maven record the
project's checksums (`-D…trustedChecksums.record=true`). Then it prints the
build with the genuine jars and with six bytes appended to the
`commons-lang3` jar in the local repository: before the hosted scan, after
it, and after `rollback --offline`; and the lines the scan added, its
warnings, and whether `maven.config` after the undo is the project's.

- `TCK_SHAPES=a,b` runs only those shapes: `origin-aware-default`,
  `origin-aware-default-fail-if-missing`, `sha1-default`, `default-basedir`,
  `origin-aware-explicit`, `all-as-hosted-writes`,
  `sparse-directory-fail-if-missing`, `sparse-directory`, `jvm-config`,
  `origin-aware-explicit-fail-if-missing`.
- `TCK_LINES=5` prints more `[ERROR]` lines of a failed build (2 by default).
- `PROBE_DIR=<dir>` keeps each shape's `maven.config` before and after, the
  scan's JSON and the pom.

On 585a105, Maven 3.9.11: after the scan the tampered jar is accepted in
`origin-aware-default`, `sha1-default`, `default-basedir` and `jvm-config`,
and the genuine build fails in the two `…-fail-if-missing` shapes whose
config leaves a setting unset; the rollback restores only `jvm-config`. The
three controls (`origin-aware-explicit`, `all-as-hosted-writes`,
`sparse-directory`) keep rejecting it. With the fix of `20261224T200222Z.patch`
nothing is appended in any shape; the `…-fail-if-missing` shapes then fail on
the patched artifact alone (#3083).

A shape takes about 30 seconds once the suite is built.
