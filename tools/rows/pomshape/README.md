# pomshape: one Maven declaration in several markup shapes

Rows for #715 (several pom scanners). The same dependency written with
comments inside it, commented out above the live one, `<exclusions>`
first and the coordinates in reverse order, each value on its own line, a
CDATA version, declared twice, in `<dependencyManagement>` under a
commented-out version, beside a plugin's own `<dependencies>`, and in a
pom with a BOM and CRLF.

- The scan's scope against real Maven: `poms/*.xml` through
  `../mvnscope/pomrow.sh <name> poms/<name>.xml commons-io/commons-io`
  (live version 2.15.1, decoy 2.11.0, both jars in the `WARM` repository).
- Vendored mode against real Maven: `scratch_pom_shapes.rs` appended to
  `crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (never
  committed; it needs `scratch_socket` of `../mvnmirror/`, which the file
  repeats), `SOCKET_PATCH_MAVEN_E2E_REQUIRED=1 cargo test -p
  socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture
  --exact zz_scratch_pom_shapes`. `ROW_SHAPE=<name>` runs one shape,
  `ROW_BOM_CRLF=1` adds a BOM and CRLF. Per shape: Maven's jars before,
  `vendor`, the pom's version counts, Maven's jars after, `vendor
  --check`, `vex`, `vendor --revert` and whether the pom came back byte
  for byte.

12-27 11Z, `main` 585a105, Maven 3.9.11: clean. The scan asks about the
version Maven builds in all nine shapes (both versions for the one
declared twice). Vendored mode wires all eight shapes: Maven then builds
the `-socket.` jar, the check verifies, `vex` attests, and the undo
restores the pom byte for byte, with and without a BOM and CRLF. Hosted
mode was not run.
