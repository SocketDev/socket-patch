# A crawl under a descriptor limit

`crawlers/walk_pool.rs` says a failed `read_dir` or open, `EMFILE`
included, reads as "absent", and budgets descriptors so that it does not
happen above a soft `RLIMIT_NOFILE` of 128 (one walk thread below it).

- `mk.py <dir> <n>`: one project with `n` installed packages in each of six
  ecosystems (npm with nested and scoped copies, PyPI in `.venv`, gems under
  `vendor/bundle`, Composer, a Cargo registry and a Maven repository under
  `<dir>/home`). Hand-made files, no package manager.
- `countapi.py <port> <log>`: a patch API with no patch that logs how many
  purls of each ecosystem every batch request asks for. Point
  `SOCKET_PROXY_URL` at it (no token).
- `rows.sh <cli> <work> [n] [limits...]`: the agent scan under each limit,
  under `strace`.

On 585a105 with n = 1500 (10,740 packages, 20,375 directories): every limit
from 16 to 1024 scans 10,740 packages with no `EMFILE`. At 14 the scan still
counts 10,740 with 1,032 failed calls; at 12, 11 and 10 it exits 0 with
`scannedPackages: 9240` and no warning (one ecosystem's 1,500 dropped). No
real limit is that low (macOS's default is 256).

## `apply`, `apply --check`, `vex` and `rollback` under a limit

- `mkmanifest.py <dir> <n>`: after `mk.py`, an agent manifest with one
  record (one file) for each npm, PyPI and gem package, and both blobs.
- `applyrows.sh <cli> <work> [n] [limits...]`: a new project per limit;
  the four commands under `strace`, each command's event counts, how
  many of the 3n files hold the patch afterwards, and the `EMFILE` count.

On 585a105 with n = 300 (900 records), limits 1024, 64, 32, 20, 16 and
12 (entry 12-22 05Z, L1136): `apply` applies 900, `apply --check` reads
900 as patched, `vex` writes 900 statements, `rollback` restores 900 and
no file holds the patch. The CLI's own calls never fail with `EMFILE`;
under 20 and below, the `npm root -g` and Yarn lookups a project
`rollback` starts do (inside node), and the result is the same.

## A hosted or vendored scan under a limit

- `scanrows.sh <tool> <hosted|vendored> [limits...]`: a fresh npm, Yarn 1,
  pnpm or Bun project (`left-pad@1.3.0`, `is-odd@3.0.1`) per limit, the
  scan against `../hapi.py` under `strace`, and a hash of every project
  file outside `node_modules` (the artifact's `vendoredAt` aside) against
  the same scan with no limit. `ulimit -n` sets the soft and the hard
  limit.

On 585a105 (entry 12-22 19Z, L1166), the four tools in both modes under
256, 64, 32, 20, 16 and 12: every run exits 0 with `status: success` and
the tree of the run with no limit. No call fails with `EMFILE` at 16 or
above; at 12 three do in each vendored scan and the result is the same.
Not run: larger projects, the other ecosystems, an undo under a limit.
