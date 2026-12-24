# mvninherit: a pom that inherits vendored Maven wiring without being a module

Rows for #3074. Vendored Maven puts its pin (or a rewritten managed version) and a file repository
at `file://${maven.multiModuleProjectDirectory}/.socket/vendor/maven2` into a pom other poms
inherit. The planner reads the module list and the parents above it, never the poms that name a
wired pom as their `<parent>` from outside the module list. Such a pom is built on its own; when
Maven's launcher root for it is not the vendored root, the suffixed version resolves nowhere.

Vendored mode needs the suite's stand-in for the patch service, so the rows are scratch tests for
the end of `crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (never committed):

```
cat maven_vendored_inheritor.rs maven_vendored_shared_parent.rs >> <repo>/crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs
cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact <name>
```

- `maven_vendor_scratch_inheritor_outside_the_module_list`: a reactor root (`pom.xml`, module
  `a/`) and `it/pom.xml`, which has the same `<parent>` and is in no module list; `vendor` at the
  root. `INH_ROWS="none jvm.config wrapper/maven-wrapper.properties"` picks what `it/.mvn` holds,
  `INH_DECL=managed|property|literal` how the poms name the version (the root's management with
  version-less declarations, a root property, a literal in each pom), `INH_CONFIG=auto|none` is
  `--maven-config`, `INH_SECOND=1` also runs `vendor` in `it/` afterwards (written, not run on
  12-24). Each row prints the builds before the run, what `vendor` says and writes, real Maven in
  `it/` (cold), with `-f it/pom.xml`, at the root and in `it/` again, `vendor --check`,
  `vendor --revert`, the tree against the staged one and the build in `it/` after it.
- `maven_vendor_scratch_shared_parent_beside`: `parent/pom.xml` (packaging `pom`) and
  `svc/pom.xml` with `<relativePath>../parent/pom.xml</relativePath>`, side by side in one
  checkout. `SIB_TARGET="parent svc"` picks where `vendor` runs; `SIB_DECL=deps|managed|module`
  whether the parent declares the dependency, only manages it, or manages it and lists a module
  `app/` that uses it; `SIB_REMEDY=1` follows a refusal's printed advice
  (`mvn -q dependency:resolve`), vendors again, installs the parent (`mvn -q -N install`) and
  vendors once more.

On `main` (585a105), Maven 3.9.11:

- `it/` with `jvm.config`, `INH_DECL=managed`: `vendor` exits 0, applied, `vendor --check`
  exits 0, the root builds the patched jar, and `cd it && mvn` and `mvn -f it/pom.xml` exit 1
  ("Could not find artifact …-socket.5e6f7081 in socket-patch-vendor
  (file://…/it/.socket/vendor/maven2)"). With no `it/.mvn` the inheritor builds the patched jar.
  With `property` or `literal` the inheritor keeps building the upstream jar. With
  `INH_CONFIG=none` and no `it/.mvn` the cold build in `it/` exits 1 (#430's cause).
- `SIB_TARGET=parent` with `deps` or `module`: exit 0, applied, and `cd svc && mvn` exits 1 the
  same way. With `managed`: skipped, `vendor_maven_version_not_selected`, nothing written.
- `SIB_TARGET=svc SIB_DECL=deps SIB_REMEDY=1`: refused `nothing_wired`
  (`management_unresolved`), nothing written; the advice changes nothing; with the parent
  installed the refusal becomes `conflicting_managed_version`, "at 1.10.0, not 1.10.0".
- Every `vendor --revert` exits 0, the tree equals the staged one and the inheritor builds again.

The red unit test is `entries/refactor/20261224T071741Z.patch`.
