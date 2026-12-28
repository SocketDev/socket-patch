# auditrows: the project's own audit before and after a scan pins a package

Rows for #3123. Each takes a release with a live advisory, locks and
installs it with the real tool, runs the tool's own audit (the control),
scans in hosted or vendored mode against a stand-in, reinstalls, and runs
the same audit again. The stand-ins' patches change one line and claim a
made-up advisory, so each row shows an advisory the patch does not fix.

- `js.sh <new-work-dir> <cli> <npm|pnpm|yarn1|bun|berry> <vendored|hosted>`:
  `minimist` 1.2.5 (GHSA-xvch-5gv4-984h) against `../hapi.py`; `npm audit`,
  `pnpm audit`, `yarn audit`, `bun audit`, `yarn npm audit`. berry needs
  `BERRY_JS=<yarn.js>` (`npm i @yarnpkg/cli-dist@4.9.2` in a scratch
  directory). Every install runs on caches under the work directory.
- `py.sh <new-work-dir> <cli> <rq|uv> <vendored|hosted>`: `idna` 3.6
  against `../pypi/pyapi.py`; `uvx pip-audit -r`, `pip-audit --path` over a
  fresh environment, `uv export` into `pip-audit -r`, and `uv audit`
  (which needs `api.osv.dev`: exit 2 in the sandbox, before and after).
- `cargo.sh <new-work-dir> <cli>` with `REPO=<repository>`: `smallvec`
  1.6.0 (RUSTSEC-2021-0003) and the `deny.toml` of `cargo deny init`;
  `cargo audit` and the four `cargo deny check` gates before the scan,
  after an agent `apply --offline`, after `vendor` through
  `../undofail/drive.sh` (build its `scratch_drive` test target first),
  and in the control: the user's own path `[patch]` of the untouched
  crate. The tools: `cargo install cargo-audit --version 0.23.0 --locked
  --root <dir>` and `cargo-deny --version 0.22.3` (about 3 minutes each),
  `<dir>/bin` on `PATH`. The advisory database comes from
  `github.com/rustsec/advisory-db`, which the sandbox reaches.
- `hold.patch`: a scratch test for the end of
  `crates/socket-patch-cli/tests/e2e_redirect_cargo_build.rs` (never
  commit it) that holds the suite's hosted project and its stand-in
  registry open: `ROW_OUT=<file> ROW_STOP=<file> <the test binary>
  --ignored --exact zz_row_hold`, read the fresh checkout and its cargo
  home from `ROW_OUT`, copy both, run the gates with `CARGO_HOME` on the
  copy, then create `ROW_STOP`. The patch also swaps the suite's `cfg-if`
  for `smallvec = "=1.6.0"`; without those two hunks the project is on
  `cfg-if`, which has no advisory (the `sources` rows used that one).

12-28 17Z, `main` 585a105, cargo 1.100.1, Yarn 4.9.2, Bun 1.4.5, npm
10.9.9, pnpm 10.28.0, Yarn 1.22.22, uv 0.11.32:

| Tool | Before | Vendored | Hosted |
|---|---|---|---|
| `cargo audit` | exit 1 | exit 0, nothing | exit 0, nothing |
| `cargo deny check advisories` | exit 1 | exit 0 | exit 0 |
| `cargo deny check sources` | exit 0 | exit 0 | warns, exit 0; `unknown-registry = "deny"`: exit 8 |
| `yarn npm audit` (4.9.2) | exit 1 | exit 0 | exit 0 |
| `bun audit` | exit 1 | exit 0 (documented) | exit 0 (documented) |
| `npm audit`, `pnpm audit`, `yarn audit` | names it | names it | names it |
| `pip-audit` (requirements and uv) | names it | names it | names it |

Agent mode: both Cargo audits as before. The controls (no socket-patch):
a path `[patch]` of the untouched crate and a `file:` resolution of the
untouched tarball go quiet the same way, so the rule is each tool's.
`allow-registry` takes a hosted pin's exact index URL, with or without
`sparse+`; the host or a prefix is refused.

## 12-28 19Z: the ecosystems #3123 left (its comment of that hour)

- `go.sh <new-work-dir> <cli> <repo>` with `GOVULN=<govulncheck>` and
  `GOVULNDB=<directory of OSV entries>`: `golang.org/x/text` v0.3.6
  (GO-2021-0113, GO-2022-1059), `govulncheck ./...` and `-mode binary`
  before, after an agent `apply --offline`, after `vendor` through
  `../undofail/drive.sh`, after `get <uuid> --mode hosted` against
  `goapi.py` and a file proxy, and in the control (the user's own
  directory `replace`). `vuln.go.dev` is out of the sandbox's reach: the
  entries are `data/osv/GO-*.json` of the `golang.org/x/vulndb` module zip
  (`curl -L https://proxy.golang.org/golang.org/x/vulndb/@v/<version>.zip`,
  the version from `/@latest`), unzipped flat into one directory.
- `goapi.py`: the patch API for one hosted Go patch (`view/<uuid>` and a
  `patches/package` grant with a `goproxy` override), after the mocks of
  `tests/e2e_golang_hosted_build.rs`.
- `gem.sh <new-work-dir> <cli> <repo> <vendored|hosted>` with
  `AUDIT_GEM_HOME` and `AUDIT_HOME` (where `gem install bundler-audit` and
  `bundle-audit update` ran): `rack` 2.2.3 against the repository's gem
  stand-in (`../wrapgem/svc.rb`).
- `composer.sh <new-work-dir> <cli> <repo> <vendored|hosted>`:
  `firebase/php-jwt` v5.5.1; vendored through `../undofail/drive.sh`,
  hosted against `../composer/capi.py` (the lock only). The project's
  `.gitignore` must say `/vendor/`: an unanchored `vendor/` also ignores
  `.socket/vendor/` and the vendored run refuses, as documented.
- `js.sh` under a pnpm shim (`npm i pnpm12@npm:pnpm@12 pnpm11@npm:pnpm@11`,
  a `pnpm` script on `PATH` that runs `bin/pnpm.mjs` or `bin/pnpm.cjs`):
  give each run a valid `PORT`. A scan that exits 1 leaves an unpinned
  project whose audit "names it before and after".
- `nuget_audit.rs`: scratch rows for the end of
  `tests/e2e_nuget_dotnet_build.rs`, with the suite put on
  `Newtonsoft.Json` 12.0.3 (its header says how); the SDK as in
  `../nugetundo/README.md` (`sdk:10.0` gave 10.0.405).

| Tool | Before | Agent | Vendored | Hosted |
|---|---|---|---|---|
| `govulncheck ./...`, `-mode binary` (v1.11.0, go 1.27.5) | exit 3 | exit 0, nothing | exit 0, nothing | exit 0, nothing |
| `bundle-audit check` (0.9.3) | exit 1, 39 | not run | exit 1, 39 | exit 1, 39 |
| `composer audit`, `--locked` (2.8.12) | exit 1, 2 | not run | exit 1, 2 | exit 1, 2 (`--locked`) |
| `pnpm audit` (12.31.0, 11.29.1) | names it | not run | names it | names it |
| `dotnet restore` audit (SDK 10.0.405) | NU1903 | not run | NU1903 | NU1903 |
| `dotnet list package --vulnerable` | names it | not run | names it | exit 1 against the suite's stand-in feed |

The Go control (the user's own `replace` to a directory copy of the
untouched module) goes quiet the same way. The last row is the .NET CLI
on a source whose index lists `PackageBaseAddress` only: a hand-made feed
of that shape gives the same `Object reference not set to an instance of
an object`, and with a `RegistrationsBaseUrl` resource it exits 0 and
names the advisory. What the patch service's index lists was not read.
