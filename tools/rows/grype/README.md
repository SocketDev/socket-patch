# `vex --grype-config` against Grype's own readers (2026-12-17 17Z)

No Grype runs in the sandbox (its release needs a newer Go than 1.24),
so these ask the libraries Grype loads its config and its VEX documents
with. Build each Go program in its own directory with
`GOTOOLCHAIN=local GOFLAGS=-mod=mod`, a `go mod init` and the `go get`
named below.

- `oracle/` (`go get github.com/spf13/viper@v1.21.0`): reads a JSON array
  of `{id, text}` configs and prints, for each, what a viper load decodes
  `vex-documents` to and the rest of the settings. viper is what Grype's
  config library reads each file with.
- `grows.py gen <cases.json>` writes 15,044 config shapes (18 heads, 38
  spellings of the key and its list, 9 tails, LF and CRLF, a cut final
  newline). `harness.patch` adds a scratch test to
  `vex/grype_config.rs` that runs the editor over them
  (`GRYPE_CASES`, `GRYPE_OUT`, `GRYPE_ENTRY`, test `scratch_rows::rows`);
  never commit it. `grows.py cmp <cases.json> <editor.json> <oracle>
  [entry]` compares: a write must leave a config the loader reads, with
  the same settings and the list plus (or minus) the entry; "unchanged"
  on add must be a document the loader reads; "unchanged" on remove must
  not be. Its capital-letter headings are the findings.
- `probe/` (`go get github.com/anchore/fangs@v0.1.0`, the newest that
  builds on Go 1.24; its finders equal v0.1.1's): Grype's config loader
  as `grype` sets it up. Run it in a directory: it prints the configs
  found from there, `fail-on-severity`, the merged `vex-documents`, and
  whether each document opens. Clear `HOME` and the `XDG_*` variables.
- `csafprobe/` (`go get github.com/gocsaf/csaf/v3@v3.3.0`): the two steps
  of Grype's VEX processor for a list of documents: the first one picks
  the reader, and a CSAF reader loads every one. Grype's own samples are
  in its module under `grype/vex/testdata/vex-docs/`
  (`go mod download github.com/anchore/grype@v0.124.0` unpacks the source
  although the build is refused).
- `mk.sh <dir> [purl ...]` writes a project with a manifest of those
  patches (none: an empty manifest, so `vex` fails and removes the
  document). `sp.sh <dir> <args>` runs the built CLI there with a clean
  environment and prints the exit code, stdout and stderr.
