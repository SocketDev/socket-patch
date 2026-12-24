# mvnmodule: which `.mvn` a Maven build reads, around vendored and hosted Maven

Rows for #3071 (a module with a `.mvn` of its own) and for the vendored half of #2786 (a `.mvn`
above the project). Maven's launcher takes the nearest directory at or above the pom that holds
a `.mvn` DIRECTORY as `${maven.multiModuleProjectDirectory}`, and reads that directory's
`maven.config` and `jvm.config`.

Vendored mode needs the suite's stand-in for the patch service, so its rows are scratch tests
for the end of `crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (never committed):

```
cat maven_vendored.rs maven_vendored_undo.rs maven_vendored_above.rs >> <repo>/crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs
cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact <name>
```

- `maven_vendor_scratch_module_mvn_dir` (`MVNDIR_FILES="none maven.config .gitkeep"`, paths
  under `a/.mvn`): a two-pom reactor; what `vendor` says and writes, then the jar real Maven
  copies when started in `a/`, with `-f a/pom.xml`, at the root, and in `a/` again, and
  `vendor --check`.
- `maven_vendor_scratch_module_mvn_dir_undo` (`MVNDIR_FILES`, `MVNDIR_UNDO=rollback|revert`):
  vendored first, the module's `.mvn` added afterwards; `vendor --check`, a second `vendor`,
  the undo, and the tree against the one before vendoring.
- `maven_vendor_scratch_mvn_above_the_project` (`MVNDIR_CONFIG=auto|none`,
  `MVNDIR_UPPER="maven.config jvm.config"`): the project at `repo/svc/` under a checkout whose
  root holds the `.mvn`; which upper files a Maven started in `svc/` reads before the run,
  after it and after `rollback` (each sets a property, read with `help:evaluate`), and the
  build of a second clone.

Hosted mode runs on the bench's fixture (`../bench/README.md`: `ROWS_HOME` holds `sp-main` and
`fx/maven.serve.log`; `ROWS` is a scratch directory):

```
./hostedrow.sh <name> none|maven.config|.gitkeep|settings.xml
```

It prints the scan's exit code, its warning codes (the one to look for is
`redirect_maven_trusted_checksums_unenforced`) and the `.mvn` files of the tree.
