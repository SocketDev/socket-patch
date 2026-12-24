# mvnmember: `vendor` run in a module of a Maven reactor the planner refuses at its root

Rows for #3072. The vendored `not_build_root` guard asks the reactor planner whether a pom above
the project lists it, and takes a planner refusal as "no reactor", so a module of such a reactor
is vendored as a project of its own and a Maven started at the reactor root cannot resolve the
patched version (it looks under `${maven.multiModuleProjectDirectory}`, the directory it was
started in).

Vendored mode needs the suite's stand-in for the patch service, so the rows are scratch tests for
the end of `crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (never committed):

```
cat maven_vendored_member.rs maven_vendored_member_upgrade.rs >> <repo>/crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs
cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact <name>
```

- `maven_vendor_scratch_member_of_a_refused_reactor`
  (`MEMBER_ROWS="control sibling-mvn own-mvn outside latin1"`, `MEMBER_UNDO=revert|rollback`):
  the suite's fixture as module `a` of a reactor at `repo/build/` in a git checkout at `repo/`.
  The rows: the reactor lists `a` alone; it also lists `lib`, which holds `.mvn/jvm.config`; `a`
  itself holds `.mvn/jvm.config`; it also lists `../shared`; its root pom is ISO-8859-1 with a
  `é`. Each prints the builds before the run (at the root, in `a/`), what `vendor --dry-run`
  answers at the reactor root (on a copy), what `vendor` in `a/` says and writes, then real
  Maven at the root, with `-pl a`, with `-f a/pom.xml`, in `a/`, and at the root again once the
  local repository holds the suffixed version, `vendor --check`, the undo and the root build
  after it.
- `maven_vendor_scratch_member_upgrade` (`SP_OLD=<an older binary>`,
  `MEMBER_ROWS="sibling-mvn outside"`, `MEMBER_UNDO=revert|rollback`): the module vendored by
  `SP_OLD`, then the binary under test: `vendor --check`, a second `vendor`, `repair` with the
  vendored jar deleted, the undo against the staged tree, and the root build.

`main`'s binary for `SP_OLD`: build `socket-patch-cli` at the red-test commit and copy
`target/debug/socket-patch` away before applying the fix.

On `main` (585a105), Maven 3.9.11: the control is refused `not_build_root`; the other four rows
exit 0 with the patch applied, `vendor --check` exits 0, and `mvn` and `mvn -pl a` at the reactor
root exit 1. With the fix of `entries/refactor/20261224T054456Z.patch` all five are refused and
nothing is written.
