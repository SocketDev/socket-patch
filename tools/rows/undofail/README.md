# undofail: a vendored Go or Cargo undo that cannot delete its artifact

The Go and Cargo reverts drop the result of the delete of
`.socket/vendor/<eco>/<uuid>/` (`let _ = remove_tree_and_prune`); every
other backend reports it. The 12-19 11Z entry read that and could not run
it. These rows run it: one file of the vendored copy is made immutable
(`chattr +i`), so the delete fails with EPERM.

Vendoring needs the suites' stand-in for the patch service:

```
cp scratch_drive.rs <repo>/crates/socket-patch-cli/tests/      # never committed
cargo test -p socket-patch-cli --test scratch_drive --no-run
```

- Go: `../gotools/mk.sh <dir>`, then a module `<dir>/repo` that requires
  `example.com/upstream v1.0.0` (`. <dir>/env`, `go mod download`,
  `go mod tidy`), `cp -r <dir>/project/.socket <dir>/repo/`, and
  `./drive.sh <repo> <dir>/repo "GOMODCACHE=<dir>/gopath/pkg/mod|GOPATH=<dir>/gopath|GOFLAGS=-mod=mod|GOPROXY=file://<dir>/proxy|GOSUMDB=off" "vendor|--json|--cwd|<dir>/repo"`;
  `cp -a <dir>/repo <dir>/vend0`.
  `./gorow.sh <cli> <dir> <label> vendor --revert | rollback --yes --offline | remove <purl> --yes --offline`.
- Cargo: a project with `hex = "=0.4.3"` and a `CARGO_HOME` of its own at
  `<dir>/home`, built once; `../nugetout/stage_file.py` with hex's
  `src/lib.rs` and a copy that upper-cases its table; `./drive.sh <repo>
  <dir>/app "CARGO_HOME=<dir>/home" "vendor|--json|--cwd|<dir>/app"`;
  `cp -a <dir>/app <dir>/vend0`. `./cargorow.sh <cli> <dir> <label> <args>`.

Each row prints the command's exit and output, what is left under
`.socket/vendor`, the ledger and manifest counts, the wiring line, the
build, `vendor --check`, then the same command with the flag cleared.

12-27 11Z, `main` 585a105, go 1.27.5 and cargo with real hex 0.4.3: clean.
All six rows exit 0 with `Warning: could not delete
.socket/vendor/<eco>/<uuid>, which no ledger entry owns: Operation not
permitted (os error 1)` (`cleanup_failed` under `--json`), the wiring is
gone and the build is on the upstream copy (`PRISTINE`, `ab`). `vendor
--revert` run again removes the directory ("Removed 1 orphaned vendor
directory"); after `rollback` or `remove` the same command finds no patch
and leaves it, and `vendor --revert` sweeps it.

Always `chattr -R -i <dir>` before deleting a work directory.
