# Tools installed with `go install` before a global Go apply

`apply -g` patches the module cache in place; a tool built earlier keeps
the unpatched module. `apply -g` warns `go_installed_tool_stale` and
`vex -g` omits the patch while such a tool remains (#422).

- `mk.sh <dir>`: a GOPATH of its own, `example.com/upstream@v1.0.0` and
  two releases of `example.com/tool` behind a file proxy, and a project
  directory with a hand-made record for upstream's `lib.go`. `. <dir>/env`
  sets the Go environment.
- `row.sh <work-dir> <cli>`: tools installed before the patch in `bin/`,
  in the cross-compiled `bin/linux_arm64/` and in a `GOBIN`; `apply -g`,
  the printed remedy, `vex -g` before and after, with and without `GOBIN`
  in the environment.

- `nogo.sh <work-dir> <cli>`: the same tool, with `go` off `PATH` for
  `apply -g` and `vex -g`, then on it again.

12-20 03Z: with `go` off `PATH` both warn "could not run `go version -m`"
under `go_installed_tool_stale` and `vex -g` attests; the contract says so
("VEX is not withheld"). With `go` back, `vex -g` withholds.

12-20 01Z: clean. Each tool is named, the remedy rebuilds it from the
patched cache, and `vex -g` then attests. A tool in a `GOBIN` no setting
names any more is out of reach, as the docs say. `apply --check -g` is in
sync while a stale tool remains. Entry 11-29 21Z ran `rsc.io/hello`, a
module path with capitals and `go env -w GOBIN`.
