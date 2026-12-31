# wsfuzz: the bench's hosted fixtures as workspaces, garbled and cut

`../filefuzz/README.md` ends: "One project per tool ... A reader of a shape the fixture does
not have (a workspace, a second lock, Kotlin scripts, `buildSrc`) is not reached." `mkws.py`
gives seven of the bench's fixtures that shape, and `../filefuzz/hostfuzz.py` then runs over
the files it wrote (entry 12-31 01Z; L1640, L1641).

- `mkws.py <fx dir> <pm> ...` (cargo npm pnpm uv gradle maven golang) rewrites
  `<fx dir>/<pm>/<pm>-hosted/pristine/project` in place (the generated project is kept beside
  it as `project.flat`) and prints the files it wrote; keep its output as
  `<fx dir>/wsfiles.txt`. The shapes are in its docstring: Cargo `[workspace]` members,
  exclude and `[workspace.dependencies]` with a `workspace = true` member; npm `workspaces`
  with the lock's link entries; `pnpm-workspace.yaml` with a negation, `catalog` and
  `catalogs`, and the lock's importers; a uv workspace with `[tool.uv.sources]`; a Gradle
  build with a Kotlin subproject, a version catalog, `buildSrc`, two included builds, two
  applied scripts and a second lockfile; a Maven reactor with a managed version, a parent and
  `.mvn/`; `go.work` with a second module.
- `pass.sh <fx dir> <rows dir> <label> [P]` runs `hostfuzz.py` over those files for each pm,
  P at once; `FZ_BASE`, `FZ_KINDS`, `FZ_MAX`, `FZ_CMDS`, `FZ_BIN` pass through, `PMS="a b"`
  picks. Do not edit it while a pass runs: bash reads a script as it goes, and the edit made
  the first pass here end on a syntax error after its work was done.
- Two passes on one pm share its `work/project`: for a second pass at the same time copy
  `<pm>/<pm>-hosted/pristine/project`, `<pm>.serve.log` and the pm's line of `wsfiles.txt`
  into another `<fx dir>` (the patch API is the same process).

The controls, a wet hosted scan of each shape: Cargo pins the crate in the root manifest, in
`[workspace.dependencies]` and in a member's `[dependencies.<crate>]` table; npm and pnpm
pin in the lock (pnpm also writes `trustLockfile: true` into `pnpm-workspace.yaml`); Maven
pins in the root pom; Gradle pins; uv answers `redirect_uv_project_unsupported` and Go
`user_patch_conflict` with `redirect_golang_not_in_module_graph` (both skip, exit 0).
`rollback` ends at `hosted_restore_refused` for Cargo, npm and pnpm in the flat fixture too:
the bench has no upstream registry.

12-31 01Z on 585a105 (debug build), 44 files of seven tools; per project `scan`, `vex`,
`list`, `rollback`. "Both fixes" is `main` with `entries/refactor/20261230T212931Z.patch`
(#3145) and `20261230T234613Z.patch` (#3146) applied.

```
binary       base     kind      tools           projects   recorded
main         fresh    garbled   7                  5,409   1: settings.gradle cut inside `apply from:` (#3146's line)
main         pinned   garbled   6 (no Gradle)      3,680   4: a multibyte character before a pin's url in Cargo.lock,
                                                              package-lock.json, pnpm-lock.yaml, pom.xml (#3145's line)
both fixes   pinned   garbled   7                  5,419   0
both fixes   fresh    garbled   Gradle             1,735   0
both fixes   fresh    cut       7                  7,756   0
both fixes   pinned   cut       7                  8,222   0
```

On the binary with both fixes `scan` exits 0 in 23,044 projects and 1 in 88, each stdout one
JSON document. Not run: the cut passes and Gradle's pinned pass on `main`'s binary (it
differs from the other only at the two sites); vendored mode; a Yarn, Bun, vlt, Poetry, PDM
or NuGet workspace; a Gradle build whose settings script is Kotlin.

Caveats: the lock entries `mkws.py` adds were written by hand, not by the tools; one project
per tool at scale 0.02, a debug build, Linux, root; the bench's API serves no blob, so `vex`
attests nothing and `rollback` restores little.
