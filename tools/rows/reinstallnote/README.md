# The reinstall note after an undo, by build tool (#3045; entry 12-23 15Z)

`rollback` warns `reinstall_required` ("unwired packages keep their
patched bytes in installed trees until the next package-manager install")
for every reverted vendored or hosted entry it did not restore in place.
These rows ask each build tool what its next build reads, with nothing
run in between.

- `gradle_vendored.rs`: `gradle_vendor_scratch_rollback_note` for the end
  of `crates/socket-patch-cli/tests/e2e_vendor_gradle_build.rs`.
- `maven_vendored.rs`: `maven_vendor_scratch_rollback_note` for the end of
  `e2e_vendor_maven_build.rs`; it also lists the suffixed version's
  directory in the local repository.
- sbt, both modes: `SCRATCH_VARIANT=rollback` of the scratch tests in
  `../publish/` (`sbt_vendored.rs`, `sbt_hosted.rs`).
- Never commit them. Run each with `cargo test -p socket-patch-cli --test
  <suite> -- --ignored --exact <name> --nocapture` (about 20 s a row once
  the target is built).

12-23 on 585a105, Gradle 8.14.3, Maven 3.9.11, sbt 1.13.0: all four rows
warn, and the next build reads the upstream jar. Vendored sbt and Maven
leave no jar of the patch; hosted sbt leaves the downloaded pin under
`.socket/sbt-hosted/`, which nothing reads or removes. Not run: hosted
Gradle and Maven, Go, NuGet.
