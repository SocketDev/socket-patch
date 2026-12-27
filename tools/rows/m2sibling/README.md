# m2sibling: `vex` over a vendored build beside the base release in a cache

Rows for #3108. A vendored Maven or sbt build is pinned to
`<version>-socket.<id>` in `.socket/vendor/maven2`; the base release
that `~/.m2` or the Coursier cache holds is a sibling the build never
reads. `vex` warns `vendored_tree_out_of_sync` over it and names an
install that changes nothing.

- Real Maven: `scratch_m2_sibling.rs` appended to
  `crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (never
  committed), `SOCKET_PATCH_MAVEN_E2E_REQUIRED=1 cargo test -p
  socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture
  --exact zz_scratch_m2_sibling`. Seven `vex` runs: after `vendor`, after
  the build, after the build again, after `mvn -U`, after `mvn package`,
  with the base release deleted from the local repository, after one more
  build. Then the plain text of `vex` and `vendor --check`, and the poms
  of the local repository that name the artifact (who fetched the base
  release again).
- The suites' fixtures, appended to the file each is named after (never
  committed), `cargo test -p socket-patch-cli --test <suite> -- zz_scratch
  --nocapture`:
  - `scratch_vendor_jvm_cli.rs`: the reactor and Gradle shapes with the
    `m2` copy pristine, patched and gone; Gradle with `mavenLocal()`. It
    needs `out_of_sync_warnings` from the patch beside the 13:23Z entry
    of 12-27.
  - `scratch_e2e_sbt_vendor.rs`: sbt before and after `sbt update`.
  - `scratch_e2e_scala_cli_vendor.rs`: scala-cli with and without
    evidence.
- Cargo: `cargorow.sh <cli> <dir>` (its header says how to stage and
  vendor through `../undofail/drive.sh`).

12-27 13Z, `main` 585a105, Maven 3.9.11, cargo with real hex 0.4.3:

- Maven: the warning in every row but the one with the base release
  deleted; the next build brings it back (`maven-dependency-plugin`
  3.6.1 depends on `commons-text` 1.10.0 itself). Maven builds the
  `-socket.` jar throughout.
- Reactor fixture: warns with the `m2` copy pristine; not with it
  patched or gone. Gradle: no warning; with `mavenLocal()` it warns
  (real Gradle not run).
- sbt fixture: after `sbt update`, `not_affected` and the warning over
  the Coursier cache copy. scala-cli fixture: no warning.
- Cargo: no warning in five `vex` runs; the app prints `AB`.

With the fix of the patch, the Maven rows and both fixtures print no
warning and every statement stays `not_affected`.
