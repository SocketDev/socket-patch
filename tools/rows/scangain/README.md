# scangain: tools that walk the checkout, over what socket-patch keeps under `.socket/`

A patched copy kept as a directory (`.socket/go-patches/` in Go agent mode,
`.socket/vendor/<eco>/<uuid>/` for a vendored Go module, Cargo crate or gem)
holds the package's own `go.mod`, `Cargo.lock` or `Gemfile.lock`. These rows
ask what a tool that walks the project does with them (entry 12-29 05Z,
#3126).

Trivy as `../trivyrows/README.md` sets it up (`TRIVY`, `TRIVY_CACHE`); Syft
the same way: `docker pull anchore/syft:latest`, `docker cp <id>:/syft <dir>/`
(1.58.0 on 12-29), run with `SYFT_CHECK_FOR_APP_UPDATE=false`. The vendored
rows need the scratch driver (`../undofail/README.md`).

- `go.sh <new-work-dir> <cli> <repo>`: a module on `testify` v1.7.0 and
  `yaml.v3` v3.0.1. `testify`'s own `go.mod` names `yaml.v3`
  v3.0.0-20200313102051-9f266ea9e77c (CVE-2022-28948), which the build never
  selects. Rows: before; agent (`apply --offline`); vendored; each with the
  VEX document; the control (the user's own `replace` to a directory copy).
  Then by hand in each directory: `gofmt -l .`, `go build`, `go vet`,
  `go test ./...` and `go list ./...`. `go build ./...` leaves a binary
  `app` in the project that Syft reads: delete it before a Syft row.
- `cargo.sh <new-work-dir> <cli>` with `REPO`: `tower` 0.5.3 (`CRATE`,
  `VER`), whose `.crate` holds a 90-package `Cargo.lock`. Rows: before;
  agent; vendored; with the document; the controls (`cargo vendor`, the
  user's own path `[patch]`).
- `cargows.sh <new-work-dir> <cli>` with `REPO`: a single package and a
  workspace root with a member; before and after `vendor`: the members
  `cargo metadata --no-deps` lists, `cargo fmt --all -- --check`,
  `cargo build`, `test` and `clippy --workspace --locked --offline`,
  `cargo package --list`.
- The gem row is `GEM=typeprof VER=0.21.9 ../trivyrows/gem.sh <dir> <cli>
  <repo> vendored`. It installs into the project's `vendor/bundle`, where
  the installed gem's own `Gemfile.lock` is read too: scan the committed
  tree (`git archive HEAD`) for "before" and add `--skip-dirs vendor/bundle`
  to both scans.
- `prettier.sh <new-work-dir> <cli>`: an npm project (`left-pad` 1.3.0) that
  passes `prettier --check .`; `scan --yes` in agent, hosted and vendored
  mode against `../cap/hapi_agent.py`; the check again; `vex --output`; the
  check again.
- `batchlog.py <port> <log>`: a patch API that knows no patch and logs the
  PURLs of every batch, for asking which packages a `scan --dry-run` reads.

## On 585a105, Trivy 0.77.0 (database of 2026-12-29), Syft 1.58.0

| Project | Command | `trivy fs .` before | After | `--vex socket.vex.json` | `--skip-dirs .socket` |
|---|---|---|---|---|---|
| Go | `apply --offline` | exit 0 | exit 1: CVE-2022-28948 at `.socket/go-patches/…/go.mod` | exit 1 | exit 0 |
| Go | `vendor` | exit 0 | exit 1: the same at `.socket/vendor/golang/<uuid>/…/go.mod` | exit 1 | exit 0 |
| Go | the control | | exit 1: the same at `third_party/mod/go.mod` | | |
| Cargo | `apply --offline` | exit 0 | exit 0 | | |
| Cargo | `vendor` | exit 0 | exit 1: `bytes` 1.9.0, `tokio` 1.42.0 at `.socket/vendor/cargo/<uuid>/tower-0.5.3/Cargo.lock` | exit 1 | exit 0 |
| Cargo | both controls | | exit 1: the same two at `vendor/tower/Cargo.lock`, `third_party/tower/Cargo.lock` | | |
| gem | `scan --mode vendored --yes` | exit 0 | exit 1: `simplecov` 0.21.2 at `.socket/vendor/gem/<uuid>/typeprof-0.21.9/Gemfile.lock` | not run | exit 0 |
| npm | `scan --yes`, agent and vendored | exit 0 | exit 0 | | |

Syft: 90 packages located under `.socket/` in the vendored Cargo project, 6
in each Go project, 15 in the gem project, none before; `--exclude
'./.socket/**'` returns the project's own list.

Over this repository's own registry sources (`~/.cargo/registry/src`, 207
crates): 189 hold a `Cargo.lock`; Trivy reports from 13 of the locks and
from a `go.mod` in one crate's tests (25 findings).

Formatters: `gofmt -l .` lists 0 files before and 14 after a Go patch
(agent, vendored, the control); `gofmt -l $(go list -f '{{.Dir}}' ./...)`
lists none. `prettier --check .`: exit 0 before and in hosted mode; exit 1
after an agent scan (`.socket/manifest.json` has no final newline) and
after a vendored one (`socket-patch.vendor.json` holds a one-element array
on three lines); a `.prettierignore` line `.socket/` clears both.

Clean: socket-patch's own `scan --dry-run` (bare, hosted, vendored) over
the patched Cargo, Go and gem projects asks about 3, 5 and 5 PURLs, the
project's own. cargo lists the same members and its four workspace-wide
commands exit 0 before and after, in both projects; `go build`, `vet` and
`test ./...` pass and `go list ./...` is unchanged.

Not run: Grype and osv-scanner (no database), a vendored Composer package
or vlt directory, PyPI, Maven and NuGet vendored artifacts under Trivy,
Windows. The Cargo and gem stand-ins serve the registry's own archive with
the patched file; what the patch service packs is not visible here.
