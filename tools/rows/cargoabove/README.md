# A hosted Cargo pin below a cargo config above the repository root

Inside a git checkout the Cargo crawler reads no registry copy when a
`.cargo/config(.toml)` exists above the repository root (cargo merges a
file the run never reads). A hosted `vex` takes that for "nothing
installed" and attests from the lock's pin (#3042).

- `viewapi.py <port> <log> <purl> <uuid> <file-key> <before-file>
  <after-file>`: a patch API that knows one patch by its UUID
  (`/patches/view/<uuid>`), for `vex` over a lockfile-wired pin with no
  local record. Use `--api-url http://127.0.0.1:<port> --api-token tok
  --org o`.
- `rows.sh <cli> <work> <repo-checkout>`: the repository's hosted Cargo
  fixture (`tests/fixtures/redirect/cargo/cargo/basic/expected`, serde
  1.0.190) as a `git init` checkout at `outer/repo`, with no config above,
  an unrelated one, a crates.io directory replacement and a `[patch]` of
  the Socket index, each with no copy, a patched, an unpatched and an
  edited copy under `registry/src/patch.socket.dev-0123456789abcdef` in the
  row's cargo home. Prints the exit status, the statements and the first
  warning.

12-22 05Z (L1135): with no config above, the unpatched copy is omitted
as `not_applied` (an edited one as `hash_mismatch`), exit 1; with any
config above, every row attests `not_affected`, exit 0, no warning. A
copy under `registry/src/index.crates.io-*` is never judged, with or
without the file. In the same checkout `apply --check` over an agent
record refuses with `cargo_config_outside_root`, exit 1.
