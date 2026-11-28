[agent] Progress ledger for the scheduled Yarn classic (1.x) bug-hunt routine (label pm:yarn-classic).

Last run: 2026-11-28 (run 48), main `cfc870f`, release v5.1.0, newest yarn classic 1.22.22 (no 1.x release since). Open `pm:yarn-classic` issues: #691 (`agent:needs-human`), #2341 (filed run 48).

## Coverage matrix

H = hosted (`scan --mode hosted`), V = vendored (`scan --mode vendored`), A = agent (`scan --mode agent`, then `apply` after each fresh install; `setup` was removed in v5). Every cell runs: install, scan, fresh-checkout `yarn install --frozen-lockfile` on a cold cache, patched bytes loaded, `vex -O` attests `not_affected` naming `pkg:npm/left-pad@1.3.0`, `rollback`, then another fresh frozen install (unpatched). Local mock patch API (see known-non-bugs "Run-47 harness"). Linux only (probe workflows are switched off). CI's `yarn-classic-matrix` (1.0.2, 1.6.0, 1.7.0, 1.9.4, 1.10.1, 1.22.22) is green on the 2026-11-25 and 11-26 nightlies.

| workflow | H | V | A |
| --- | --- | --- | --- |
| Single dep, common path | pass 1.7.0 / 1.9.4 / 1.10.1 / 1.22.22 (2026-11-28), 1.0.2 (2026-11-26; < 1.10 rollback adds `integrity`, known) | pass 1.7.0 / 1.9.4 / 1.10.1 / 1.22.22 (2026-11-28); 1.0.2: yarn ≤ 1.6 installs nothing (known limitation) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-28), 1.0.2 (2026-11-26) |
| Workspaces (`^1.3.0` + `1.3.0` merged block) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26); member-dir install: #691 | pass 1.22.22 (2026-11-26) |
| CRLF yarn.lock | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| BOM yarn.lock | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| `resolutions` forcing the patched version | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| `npm:` alias (alias only / alias + direct) | refused `redirect_yarn_classic_alias_skipped`, vex omits (documented) 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| Offline mirror (`.yarnrc`, user `~/.yarnrc`, `.npmrc`, env; pruning) + `yarn add` + rollback | refused `redirect_yarn_classic_offline_mirror` in all four 1.22.22 (2026-11-28) | pass 1.10.1 / 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-28) |
| Re-run idempotency + mode switch H→V→A→H→rollback | pass 1.22.22 (2026-11-26; re-run reports `applied`, family-wide, PR #2307) | pass 1.22.22 (2026-11-26) | pass (keeps vendored ownership) 1.22.22 (2026-11-26) |
| `get <name>` / `list` / `remove <name>` | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| git dep (alone / member git copy beside registry) | pass, skips `redirect_yarn_classic_git_skipped` 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass (git-only refuses `vendor_lock_entry_not_rewritable`) 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) |
| Merge flows (two branches vendor / pin) | untested since 11-11 (runs 44–45 pass) | untested since 11-11 (#1610 fixed) | n/a |
| Global (`-g`) | refused `global_scope_unsupported` 1.22.22 (2026-11-28) | refused (documented) | pass 1.22.22 (2026-11-28) |
| `file:` copies (dir, tarball) beside registry | pass 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass 1.22.22 (2026-11-28) | n/a |
| Interrupted runs (SIGKILL 20–500 ms) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) | untested since 11-11 |
| `sha1-` integrity / `resolved` without `#sha1` / `yarn upgrade` after pin | pass 1.22.22 (2026-11-28; rollback writes canonical sha512 / #sha1) | pass 1.22.22 (2026-11-28; upgrade drop caught by `vendor --check`) | n/a |
| macOS / Windows | probes off; last results in history (run 31 / 18) | same | same |

## Backlog

1. Merge flows (two branches each vendoring or pinning), untested since 11-11 (runs 44–45 pass).
2. CRLF / BOM lock combined with a git or `file:` copy and a workspace, H/V.
3. #2341 follow-up: check whether npm or pnpm hosted shapes that withhold every reference give the same `manifest_not_found` vex remedy. If they do, comment on #2341 instead of filing.
4. Agent-mode SIGKILL during `apply`, and `repair` after it.
5. Yarn ≤ 1.6 vendored installs nothing (exit 0) while `vex` still attests from the lock. This is a known yarn limitation but not in the user docs. Decide whether vendored mode should warn when `packageManager` names yarn ≤ 1.6.
6. `vex --grype-config` with a yarn project (needs grype; generic, low priority).
7. #691 (`agent:needs-human`): leave it alone unless a maintainer comments.

## Known non-bugs

Full list: `known-non-bugs/yarn-classic.md` (search it with `git grep`). The ones most likely to be re-filed:
- yarn 1.0.2–1.6.x install nothing (exit 0) for `file:` tarball lock entries, with or without socket-patch; CI reports vendored ≤ 1.6 as KNOWN LIMITATION.
- Hosted rollback of a lock without `integrity` lines (yarn < 1.10) adds `integrity` lines; yarn 1.7 still installs it frozen.
- With a mock patch host, hosted pins count as hosted wiring only when `--patch-server-url` names it; rollback otherwise says "Manifest not found".
- Hosted mode refuses a yarn offline mirror (`redirect_yarn_classic_offline_mirror`) and skips `npm:` alias entries (`redirect_yarn_classic_alias_skipped`); both documented.
- Agent mode patches yarn-cache copies when `--cache-folder` is a non-hidden dir inside the project; keep harness caches outside the project.
- npm 7+ `npm install` in a yarn 1 project rewrites yarn.lock, so the frozen install still passes (#1629 context).
- yarn 1 `workspaces` ignore `!` patterns.
- Lock / ledger mixed merges fail closed (`vendor --check` / `rollback` exit 1); the remedy loop is the #1072 / #991 class.
- `yarn upgrade <pkg>` / an exact `yarn add <pkg>@<ver>` re-resolve and drop a hosted or vendored pin. socket-patch fails closed (`vendor --check` exit 1, vex omits).
- `vex --json` needs `--output`; `setup` and `scan --apply` were removed in v5 (use `--mode agent` + `apply`).
