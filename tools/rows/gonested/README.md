# A nested Go module that takes the root by path

#3059 is a nested Cargo project that loads the root's manifest by path and
keeps its own lock. The Go form: the root module imports the patched
module, and `examples/basic` is a module of its own (`go.mod`, `go.sum`)
with `replace example.com/mono => ../..`. Go ignores the `replace` lines
of a module that is not the main one, so a `replace` written into the
root's `go.mod` does not reach a build started in `examples/basic`.

- `rows.sh <cli> <work-dir> [root|nested|both ...]`: `../gotools/mk.sh`
  (a file proxy, no network), the two modules in one git checkout, an
  agent record applied where the row says. Prints `go run` in each
  directory before and after, the apply lines, `apply --check`, `vex`,
  `go mod tidy -diff`, `go build` and `go vet` in each. `MK=<path>` names
  another `mk.sh`.

12-24 11Z, 585a105, go 1.27.5: clean. `apply` at the root patches the
root's build and leaves the nested module on the upstream copy; the nested
module builds, vets and is tidy before and after, and `apply` there patches
it too. With the record at a root whose `go.mod` does not require the
module, `apply` exits 1 and writes nothing ("not in this project's build
graph … its replace would be ignored"). Vendored mode, through the suites'
stand-in vendoring service (`scratch_drive`, entry 12-12 19Z): the same,
and `rollback` from the root reverts both directories and leaves both
`go.mod` files as committed. Nothing breaks the way #3059's lock does:
the nested module has its own `go.sum`, and no `require` line changes.

`go mod verify` reports "dir has been modified" for the fixture's module
before any patch, so it is the fixture's zip and not a write of the
product's (the cause was not followed).
`go mod tidy -diff` exits 1 where a directory `replace` was written,
because go's tidy drops the upstream pair from `go.sum` (the contract's
caveat; entry 12-13 23Z).
