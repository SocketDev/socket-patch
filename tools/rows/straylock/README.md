# A workspace member that keeps a lock its tool never reads (#3069)

A package that was locked alone and then moved into a workspace keeps its
old lock. npm, Bun, vlt, Yarn 1 and uv install the member from the lock at
the workspace root and never read the member's. #3069 ran a bare scan from
a vlt workspace root over that layout; these rows run the other tools.
Each row takes a new directory under `<work>` and deletes nothing.

- `row.sh <work> <cli> <port> <npm|bun|yarn1|pnpm> <hosted|vendored|agent>
  <stray|control>`: locks the member alone, builds the workspace with the
  real tool, copies the member's lock in (`stray`), commits, and runs a
  bare `scan --mode <mode> --yes` from the root; then the same with
  `--json`, the tool's frozen install, `vex`, a second scan, `scan --cwd
  packages/a`, and the scan again with the member's lock moved to
  `<row>/moved/`. Needs `../hapi.py <port> <log> left-pad@1.3.0 ms@2.1.3`
  and `CI=1 NO_PROXY=127.0.0.1,localhost`.
- `uvrow.sh <work> <cli> <port> <hosted|vendored> <stray|control>`: the uv
  twin (`six==1.16.0` in the root and the member). Needs `../pypi/pyapi.py
  <port> <log> <six wheel> six 1.16.0 six.py`.
- `memrow.sh <work> <cli> <port> <npm|bun|yarn1|pnpm> <stray|control>`: the
  same checkout handed to the in-memory hosted engine. Its command reads a
  JSON file list on stdin and waits for it for ever when given none;
  `bundle.py <checkout>` writes that list from the tracked files, and
  `memshow.py <result.json>` prints each project root and what it rewrote.

12-24 01Z on 585a105 (npm 10.9.9, Bun 1.4.5, Yarn 1.22.22, pnpm 10.28.0,
uv 0.11.32):

```
tool    hosted, stray               vendored, stray                          in memory, stray
npm     exit 1 under packages/a     exit 1 under packages/a                  2 roots; packages/a/package-lock.json, packages/a/.npmrc
bun     exit 1                      exit 1                                   2 roots; packages/a/bun.lock
yarn1   exit 1                      exit 0, writes packages/a (#2974);       2 roots; packages/a/yarn.lock
                                    exit 1 with the branch of #2977
uv      exit 1 (control: exit 0)    exit 1 with or without the lock          not run
pnpm    exit 0                      exit 0                                   1 root
```

Each `control` row and each "lock moved away" step exits 0 (uv vendored
aside). To see that a tool ignores the member's lock, lock the member
alone on another release (`ms` 2.1.2 against the root's 2.1.3) and run the
tool's frozen install inside the member: it installs the root's release
and leaves the member's lock as it was.

`sp-cand` in the entry is `main` with about 30 lines in `roots_below`
(ask `member_stray_lock`, then `member_unread_lock`, for each npm-family
root below the walked directory): every npm, Bun and Yarn 1 row then
exits 0. It was not kept.
