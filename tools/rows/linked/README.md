# A linked level under `.socket/`

The contract says a linked level below the project root is never
socket-patch's own. These rows put a link at one level of `.socket/` and
list the tree behind it before and after each command (#2996). Set
`ROWS_HOME` to a work directory that holds `sp-main` (the built CLI).

- `mk.py <dir> [real|linked|entry]`: an offline agent-mode npm project
  whose `.socket/blobs` is a directory, a link to a shared directory that
  also holds another project's blobs, or holds one linked entry. Then run
  `apply --offline`, `rollback --offline --yes`, `repair --offline` and
  `remove <purl> --yes --offline` in `<dir>/app` and list
  `<dir>/shared-blobs`. Every sweep is refused with a warning.
- `mkgo.sh <dir>`: an offline agent-mode Go project (real `go`, a module
  from a file proxy in a `GOMODCACHE` of its own, a hand-made record and
  its after blob).
- `gorow.sh <dir> <real|base|level|leaf>`: `apply`, `apply --check` and
  `rollback` in that project with `.socket/go-patches`, a directory below
  it, or the copy directory itself linked into another project that keeps
  its own copy of the module.
- `gradlerow.sh <dir> <real|gradle|dotsocket>`: a hosted Gradle scan and
  rollback in `app` beside a sibling project of the same repository that
  is already pinned. Needs `bench-main` (`cargo build -p
  socket-patch-bench`) and `fx/gradle.serve.log`, the output of
  `bench-main serve gradle/hosted --bin $ROWS_HOME/sp-main --scale 0.02
  --work-dir $ROWS_HOME/fx/gradle` left running. `GRADLE=1` runs `gradle
  help --offline` in the sibling at the end.

A link that leaves the repository is refused by the hosted read boundary
(`redirect_symlinked_file_unsupported`), so the Gradle rows keep both
projects in one `git init`.
