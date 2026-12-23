# What a scan leaves in what the project publishes

A scan's project builds and installs; these rows ask about the artifact
the project hands to others (#2547, #2555, #3062; entry 12-23 11Z).

- `pubrow.sh <cli> <port> <work-dir> <npm|pnpm|yarn1|bun|berry> [hosted|vendored]`:
  a package that is not private (`@acme/lib`, `files: ["index.js"]`) with
  `left-pad@1.3.0` locked by the real tool; the scan; `npm pack`; the
  `package.json` inside the tarball and whether it holds the patch URL and
  its access token. Needs `../hapi.py <port> <log> left-pad@1.3.0`
  (`HAPI_BERRY=<yarn.js>` and `BERRY_JS=<yarn.js>` for berry; do not export
  a `YARN_*` name for it, berry reads those as settings). `PNPM=<binary>`
  runs another pnpm. For the rows without a `files` list, delete the key
  in the scanned project and pack again.
- `goinstall.sh <work-dir> <cli> [none|agent|vendored|hosted-line ...]`: a
  Go command module behind `../gotools/mk.sh`'s file proxy. The mode's
  command in a fresh checkout, `go run .` there, the tree published as the
  next version (a nested module directory left out, as in a tag's zip),
  then a user's `go install example.com/tool@<version>` and
  `go run example.com/tool@<version>` from an empty directory. `vendored`
  goes through the suites' stand-in vendoring service: `REPO=<repository>`
  and `DRIVER=<the scratch_drive test binary>` (the driver's source is in
  entry 12-12 19Z; never commit it). `hosted-line` writes the hosted
  `replace` by hand; for the product's own line, run a hosted scan on the
  bench's project (`socket-patch-bench serve golang/hosted`, `../bench/sp.sh`),
  publish its `go.mod`, `go.sum` and `main.go` to a file proxy as
  `example.com/bench/app@v1.0.0` and install that.

12-23 on 585a105. npm family: with a `files` list only hosted Yarn berry
ships the token (`resolutions` in `package.json`); without one, hosted
pnpm 12 does too (`pnpm-workspace.yaml`), and npm packs a Bun project's
`bun.lock`. Vendored berry and pnpm 10 ship a `file:` entry, no token.
Go 1.27.5: agent, vendored and hosted all leave a `replace`, and
`go install <module>@<version>` then exits 1 ("contains one or more
replace directives"); the control installs.
