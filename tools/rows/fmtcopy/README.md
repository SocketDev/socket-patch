# fmtcopy: a Go patched copy after a formatter, and on a fresh clone

A Go patch keeps a copy of the module as a directory: `.socket/go-patches/`
in agent mode, `.socket/vendor/golang/<uuid>/` in vendored mode. These rows
ask what the CLI says once a formatter in write mode has rewritten the copy
(entry 12-29 07Z, the comment on #3126), and what a machine that never held
the upstream module can do with it (#3127).

One project: `github.com/stretchr/testify` v1.7.0 and `gopkg.in/yaml.v3`
v3.0.1, go 1.27.5. `gofmt -l .` lists 14 files of testify (doc comments in
the form gofmt wrote before Go 1.19); `assert/assertions.go` is one of
them, `assert/errors.go` is not.

- `go.sh <new-work-dir> <cli>` (`ROWS=<tools/rows>`): agent mode. A record
  staged with `../stage.py`, `apply --offline`, a commit, the formatter
  (`FMT`, default `gofmt -w .`), then `apply --check`, `vex`, `apply`, the
  check again, the formatter again, `rollback`. `FILE=assert/errors.go`
  patches a file gofmt leaves alone; `STOP_AFTER_FMT=1` stops after the
  first check and `vex`.
- `govend.sh <new-work-dir> <cli> <repo>`: the same with the module
  vendored through `../undofail/drive.sh` (the scratch driver, see
  `../undofail/README.md`): `vendor --check`, `vex`, `vendor` again,
  `repair`, and each undo from the formatted commit.
- `goapi.py <port> <log> <purl> <file key> <pristine file>`: a patch API
  for one agent-mode patch (batch, patch list, view, both blobs).
  `GOAPI_SEED=1` serves a newer patch of the same release.
- `goclone.sh <new-work-dir> <cli>`: machine A locks the project and takes
  the first patch with a real `scan --mode agent --yes`; machine B is a
  clone with a module cache of its own. Rows on B: go's everyday commands
  (is the module in the cache after each?), `apply --check`, then the
  newer patch through `scan --yes`, `scan --sync --yes` and `--json`,
  the skip's remedy (`go mod download`, `go build`, `go mod tidy`), `go
  mod download <module>@<version>`, and the control on A. It keeps the
  clone as `<work>/b0`. `STOP_BEFORE_NEWER=1` stops before the newer patch.
- `afterget.sh <goclone work dir> <cli>`: from `b0`, a real `get <purl>`
  of the newer patch and each step the messages name.

## On 585a105

| Copy | `gofmt -w .` rewrote | The check | `vex` | The remedy |
|---|---|---|---|---|
| agent | 14 files, the patched one among them | `apply --check` exit 1, `go_redirect_drift` | exit 1 (`hash_mismatch`) | `apply`: the committed copy again |
| agent | 14 files, none the patch's | exit 0 | exit 0, `not_affected` | none; the copy stays rewritten |
| vendored | 14 files, the patched one among them | `vendor --check` exit 1 (`vendor_hash_mismatch`) | exit 1 | `repair`, or `vendor` again: the committed copy |
| vendored | 14 files, none the patch's | exit 1 (`vendor_inventory_mismatch`) | exit 1 | the same |

The build passes in every row. `rollback` (agent, vendored), `remove`
(agent, vendored) and `vendor --revert` from the rewritten state leave
`go.mod` and `go.sum` as they were before the patch. All clean: the docs
say an agent copy is judged by its patch files and reviewed like vendored
code.

The fresh clone (#3127): `go build`, `go vet`, `go test ./...`, `go mod
tidy`, `go mod verify`, `go mod download` and `go list -m all` all exit 0
and none puts the replaced module in the cache. With a newer patch on
offer, `scan --mode agent --yes`, `scan --sync --yes` and `--dry-run` skip
it, exit 0 (`package_not_installed`, "run your package manager's install
first"); `get` records it, fails the apply and exits 1; `apply --check`,
`apply` and `vex` then exit 1 until `go mod download
github.com/stretchr/testify@v1.7.0`. Machine A updates. The same error
meets a fresh clone of the formatted commit.

## The clone with nothing new on offer, and the skip's second remedy (12-29 09Z)

- `goapi.py` sends `blobContent` and `beforeBlobContent` in the patch view
  now (`GOAPI_INLINE=0` for the 07Z behaviour). With them `scan` keeps the
  blobs in `.socket/blobs/`, the commit holds them and the clone has them.
  Without them nothing is kept: `apply --offline` on the clone exits 1, and
  an in-place update to a newer patch fails as unknown drift ("File hash
  does not match expected value"). Both were this stand-in's doing.
- `gosame.sh <goclone work dir> <cli>`: the service offers the patch the
  manifest records. Six scan forms on the clone (`<work>/b0`) and on
  machine A, then `apply`, `apply --offline` and `get <purl>` on each.
  Restore `<work>/a/app` first if `goclone.sh` ran whole (`git checkout --
  . && git clean -fd`: its last row moves A to the newer patch).
- `govendb.sh <goclone work dir> <cli> <repo>`: `scan --mode vendored
  --yes` on the clone, with the recorded patch and with a newer one, the
  checks, `vex`, and each undo. The vendoring stand-in is `scratch_two`
  (`scratch_two.rs`, appended to `../undofail/scratch_drive.rs` in the
  repo's `crates/socket-patch-cli/tests/`, never committed): it serves
  another root with an env of its own, here a copy of machine A with the
  record's two blobs written beside it, because it archives from
  `<root>/.socket/blobs`.
- `cargoclone.sh <new-work-dir> <cli>`: the same question for a crate
  patched in place (real hex 0.4.3, an empty `CARGO_HOME` on the clone).

On 585a105, content inline:

| Row | Result |
|---|---|
| clone, the recorded patch on offer: `scan` (six forms) | exit 0, `[skip] … (not installed; …)`, "1 vulnerability left to patch"; `package_not_installed`, `notInstalled: true` |
| the same clone: `apply`, `apply --offline`, `get <purl>`, `apply --check`, `vex` | "already patched", in sync, `not_affected` |
| machine A, the same scan | "1 already patched", "Nothing left to patch." |
| clone: `scan --mode vendored --yes`, recorded or newer patch | exit 0, vendored, checks pass, three undos clean |
| Cargo clone before `cargo fetch`: `apply` | exit 1, names `cargo fetch` (the docs' paragraph) |
| Cargo clone after `cargo fetch`: scan, check, build, a newer patch | applied, in sync, hex recompiled, updated |

The first three rows are the 09Z comment on #3127. The rest are clean.

Not run: a `go.work` workspace, `GOFLAGS=-mod=vendor`, `goimports` or
`gofumpt`, Prettier over a copy's Markdown and YAML, a vendored Cargo
crate or gem under a formatter, a recorded Go patch whose committed copy
is out of sync on the clone, Maven and NuGet caches on a fresh machine.

A helper that prints `exit $?` after a command substitution prints the
substitution's status: capture the code first (`afterget.sh` does).
