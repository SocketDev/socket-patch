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
