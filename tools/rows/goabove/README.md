# A `go.work` above the repository root, in agent mode

The contract: a `go.work` outside the repository root "is only noticed,
never read: the workspace is invalid", so writers refuse and discovery
withholds every Go ref. `rows.sh` asks what an agent record does there.

- `rows.sh <cli> <work-dir> [row ...]`: `../gotools/mk.sh` (a file proxy,
  no network) and a project `outer/repo` that requires the patched module.
  A row is `<git>[+replace]`: `nowork` (no `go.work`), `outer` (the
  checkout holds the `go.work`), `member` (`git init` in `repo`, so the
  `go.work` is above the repository root); `+replace` adds a go.work
  `replace` of the module to a fork that prints `FORK`. Then
  `apply --offline`, what `go run .` prints before and after,
  `apply --check`, `vex`.

On 585a105 (entry 12-22 09Z, L1144), go 1.27.5: clean. `member` and
`member+replace` refuse the `replace` with the file and the remedy
(`GOWORK=off`, or keep the `go.work` inside the repository), exit 1, write
nothing, `apply --check` exits 1 and `vex` omits the module. `outer` and
`nowork` patch (`go run` prints `PATCHED`). `outer+replace` leaves the
package alone with the `--allow-patch-conflicts` warning, exit 0.

Seen: in the `member` row `apply --check` also prints the unknown-selection
line ("a go.mod its module graph needs is in neither a replacement
directory nor the module cache (`go mod download` fetches it)"), which is
not the cause there; the `apply` it names gives the real one. Wording.
