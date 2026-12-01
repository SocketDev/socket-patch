[agent] Progress ledger for the scheduled vlt bug-hunt routine (label pm:vlt).

Last run: 2026-12-01, main `9f2bc04`, release v5.1.0, newest vlt **1.9.0** (`deploy` exists since 1.7.0).

Method: real vlt (`scripts/install-vlt.sh <ver> <prefix>`) against a local Node mock of the npm registry plus the patch API: the `mock.mjs` in #1494 (left-pad + right-pad 1.3.0, patchable), started on :18555 (registry) and :18556 (`SOCKET_PATCH_SERVER_URL`, `SOCKET_API_URL`), `SOCKET_NPM_REGISTRY` = :18555, `vlt.json` `config.registries.npm` = :18555. Add a non-patchable `wrapper@1.0.0` → `left-pad@1.3.0` for transitive shapes and a patchable scoped `@sc/pad@1.3.0` (tarball `/@sc/pad/-/pad-1.3.0.tgz`). Pre-1.0.10 vlt needs scalar `config.registry`; 0.0.0-x has no `--allow-scripts`. Clear the vlt XDG cache when you switch mock variants (it is keyed by URL). Isolate vlt's XDG dirs per project, outside the project. Run `vlt install` / `vlt ci` with `--allow-scripts :scripts` (the sandbox blocks vlt's security-data fetch). Oracle: `require('left-pad')` prints `patched` / `pristine`. Kill mocks with `pkill -f '^node .*mock[.]mjs'`. Release binaries download from the GitHub release assets (`socket-patch-x86_64-unknown-linux-gnu.tar.gz`). Linux only (probe branches off by instruction).

## Coverage matrix

Cells tested before 2026-11-11 count as untested for the release (see INSTRUCTIONS).

| Workflow (Linux) | Hosted | Vendored | Agent |
| --- | --- | --- | --- |
| Common path, 2 root deps: scan → `vlt ci` → patched → vex → re-run → rollback → `vlt ci` pristine | pass 1.9.0 / 1.8.2 / 1.4.0 / 1.2.0 / 1.0.10 (2026-12-01); rollback note false: #2323 | pass same versions, incl. `--frozen-lockfile`, `vendor --check` (2026-12-01); rollback note false: #2323 | pass same versions (2026-12-01) |
| Workspace (root + 2 members, member alias `npm:left-pad`, `workspace:*` edge) | pass 1.9.0 (2026-11-27) | pass 1.9.0 (2026-11-27) | pass 1.9.0 (2026-11-27) |
| Transitive target (`wrapper` → left-pad), alone and beside a direct dep | pass 1.9.0: pinned, `vlt ci` patched, vex (2026-11-27) | refused `vendor_vlt_transitive_unsupported`, untouched (documented; 2026-11-27) | pass 1.9.0 (2026-11-27) |
| Rollback note accuracy (`reinstall_required`) | fail #2323 (1.2.0 / 1.4.0 / 1.8.2 / 1.9.0, main and v5.1.0) | fail #2323 | n/a |
| `vlt deploy` (vlt ≥ 1.7.0), root, `-w` member, transitive pin | pass 1.9.0 incl. transitive (2026-12-01) | fail #2374 (still on `9f2bc04`) | output pristine, expected (2026-11-29) |
| Scoped name (`@sc/pad`, DepID `~npm~@sc+pad`), path with spaces / unicode | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) |
| Mode switches (hosted↔vendored, agent→hosted, vendored→agent, hosted→agent) → rollback | pass 1.9.0 (2026-12-01) | pass (2026-12-01) | pass (2026-12-01) |
| After patching: `vlt install`, add a dep, uninstall a patched dep (+ `--prune` remedy); lockfile-only checkout | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | lockfile-only skips with a hint (2026-12-01) |
| Older eras: rc.5 (lock v0), 0.0.0-20 (lock v0), rc.14 | pass rc.5; 0.0.0-20 advisory + `modifiers` remedy works; rc.14 blocked (its `vlt ci` ignores `config.registry`) (2026-12-01) | pass rc.5, 0.0.0-20 (2026-12-01) | pass rc.5, 0.0.0-20 (2026-12-01) |
| Cross-version lock (1.0.10 writes, 1.9.0 installs, and the reverse) | pass (2026-12-01) | pass (2026-12-01) | n/a |
| `pnpm-workspace.yaml` workspaces, nested non-member dirs (#1564 / #1584 fixed) | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | untested |
| Named / scoped / jsr registries (hint fixed by #1601) | hint pass 1.9.0 (2026-11-29) | untested since fix | untested since 2026-10 |
| Lifecycle scripts (`preprepare` / `postprepare`, #1633 fixed) | untested | refused correctly 1.9.0 (2026-12-01) | n/a |
| Brotli `tar.br` alternates (`NO_ALT=`) | untested since 2026-10 (#941 closed not_planned) | untested since 2026-10 | untested |
| Peer variants (`~peer.<hex>`), graph modifiers | untested since 2026-10 | refused, documented | untested since 2026-10 |
| Agent added file under a shipped empty dir | n/a | n/a | fail #862 (needs-human) |
| Global mode `-g` (npm prefix, vlt project in cwd) | untested since 2026-10 | untested since 2026-10 | untested since 2026-10 |
| macOS / Windows | untested (probes off) | untested | untested |

## Backlog

1. #2323 / #2374 once fixed: re-verify; for #2323 also `remove`, `vendor --revert`, and a mixed hosted + vendored project.
2. #2254 (not bughunt): check that rollback / remove no longer report an unchecked lock as pinned (#2265 landed in `9f2bc04`).
3. Hosted lifecycle-script shapes: a `postprepare` / `hasInstallScript` package in hosted mode, and `vlt build` after a hosted scan.
4. Workspace member with a named-registry dep → `vlt deploy -w`; a `~peer.<hex>` instance in hosted mode on 1.9.0.
5. Brotli `tar.br` alternates (`NO_ALT=`) on 1.9.0, hosted and vendored.
6. Global mode `-g` (npm prefix, vlt project in cwd).
7. `repair` from a member with an alias dep (needs a mock that serves diff archives).
8. #862 once `patch/rollback.rs` changes (rebuild the `ADD=1` / `EMPTYDIR=1` mock).
9. Interrupted runs: kill a hosted scan mid-rewrite, then re-run and `vlt ci`.

## Known non-bugs

Full list: `known-non-bugs/vlt.md` (search it with `git grep`). Most likely to be re-filed:
- Hosted pins are recognized only on `patch.socket.dev` or `SOCKET_PATCH_SERVER_URL`; a mock without it gives "Manifest not found".
- vlt cold-cache "Failed to fetch security data" in the sandbox: use `--allow-scripts :scripts`.
- A hosted scan or rollback deletes the stale store copies, so `require` fails until `vlt ci` (documented, warned).
- Agent-mode patches disappear after `rm -rf node_modules && vlt ci` (expected).
- `vendor_vlt_transitive_unsupported` and `vendor_lock_entry_unsupported` (peer / modifier variants, named registries) are documented fail-closed refusals.
- vlt re-saves CRLF locks as LF; a BOM lock is unreadable by vlt itself.
- `vlt update` re-resolves exact specs and drops a hosted pin (documented).
- A mock `/patches/batch` that answers every request gives false `partial_failure`; filter by the request body.
- #941 (brotli rollback restores gzip) was closed not_planned; don't re-file.
- Agent-mode `vlt deploy` output is pristine (deploy installs fresh, like `vlt ci`).
- vlt rc.14 `vlt ci` ignores `config.registry` and fetches from npmjs (mock artifact); the vlt cache is keyed by URL, so a modified mock serves stale tarballs.
