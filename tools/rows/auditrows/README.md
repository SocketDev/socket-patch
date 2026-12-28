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
