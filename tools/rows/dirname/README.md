# dirname: vendored Maven in a project directory with a special character

`maven_vendored_dirnames.rs` is a scratch test for
`crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (append it, run it, take it out):

```
cat tools/rows/dirname/maven_vendored_dirnames.rs >> crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs
cargo test -p socket-patch-cli --test e2e_vendor_maven_build --no-run
SCRATCH_DIRS='plain|my proj|c#|r&d|a+b|100%|a%20b' [SOCKET_PATCH_MAVEN_E2E_MVN=<mvn>] \
  <the test binary> maven_vendor_scratch_dirnames --ignored --nocapture | grep SCRATCHROW
git checkout -- crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs
```

One warm local repository and one project per name. Per name it prints: a control build before
`vendor`, `vendor`, the build as written, the build with the `maven.repo.local.tail` line taken
out of `.mvn/maven.config` (the pom's `file://` repository alone), and `vendor --check`. The
cached copy of the suffixed version is deleted before each build, or the second project is
answered from the first one's download and the row says nothing.

Results on 585a105 (entry 12-30 13Z), Maven 3.6.3, 3.9.11 and 4.0.0-rc-7: a space, `#`, `&`,
`+`, `'`, `;` and `[x]` build the patched jar on all three. A `%` is #2347, closed as not
planned on 12-15: a bare `%` makes Maven unable to read the POM, a `%XX` builds only through
the tail (3.9.2 and later). Do not refile it.

Other Maven releases: `scripts/install-maven.sh <version> <dir>` (the pinned ones). Maven
Central throttles; a first run that skips with a non-parseable cached POM passes on a retry.
A non-ASCII name fails in the control too here (the harness's locale), so it shows nothing.
