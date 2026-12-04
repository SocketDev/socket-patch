[agent] Progress ledger for the scheduled Yarn classic (1.x) bug-hunt routine (label pm:yarn-classic).

Last run: 2026-12-04 (run 50), main `d987721` (= tag v5.2.0), release v5.2.0, newest yarn classic 1.22.22 (no 1.x release since). Open `pm:yarn-classic` issues: #2511 (new: vendored on yarn ≤ 1.6), #2341 (still reproduces on `d987721`), #691 (`agent:needs-human`).

## Coverage matrix

H = hosted (`scan --mode hosted`), V = vendored (`scan --mode vendored`), A = agent (`scan --mode agent`, then `apply` after each fresh install; `setup` was removed in v5). Every cell runs: install, scan, fresh-checkout `yarn install --frozen-lockfile` on a cold cache, patched bytes loaded, `vex -O` attests `not_affected` naming `pkg:npm/left-pad@1.3.0`, `rollback`, then another fresh frozen install (unpatched). Local mock patch API (see known-non-bugs "Run-50 harness"). Linux only (probe workflows are switched off). CI's `yarn-classic-matrix` (1.0.2, 1.6.0, 1.7.0, 1.9.4, 1.10.1, 1.22.22) is green on the 2026-11-25 and 11-26 nightlies.

| workflow | H | V | A |
| --- | --- | --- | --- |
| Single dep, common path | pass 1.0.2 / 1.10.1 / 1.22.22 (2026-12-04, v5.2.0), 1.7.0 (2026-12-02), 1.9.4 (2026-11-28) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-12-04); 1.0.2 / 1.6.0 install nothing, no warning: #2511 | pass 1.0.2 / 1.10.1 / 1.22.22 (2026-12-04) |
| Workspaces (`^1.3.0` + `1.3.0` merged block; member on another version `~1.1.0` left alone) | pass 1.7.0 / 1.9.4 / 1.10.1 (2026-12-04), 1.22.22 (2026-12-02) | pass 1.7.0 / 1.9.4 / 1.10.1 (2026-12-04), 1.22.22 (2026-12-02); member-dir install: #691 | pass 1.7.0 / 1.9.4 / 1.10.1 (2026-12-04), 1.22.22 (2026-12-02) |
| CRLF / BOM / CRLF+BOM yarn.lock (incl. workspace + member `file:` copy) | pass 1.22.22 (2026-12-04), ws+CRLF 1.7.0 / 1.9.4 (2026-12-04); `file:` shape vex = #2341 | pass 1.22.22, ws+CRLF 1.7.0 / 1.9.4 (2026-12-04; rollback byte-for-byte) | pass 1.22.22, ws+CRLF 1.7.0 / 1.9.4 (2026-12-04) |
| `resolutions` forcing the patched version | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| `npm:` alias (alias only / alias + direct / + CRLF / in a workspace member) | refused `redirect_yarn_classic_alias_skipped`, vex omits (`patched_ref_unattributable`, documented) 1.22.22 (2026-12-04) | pass 1.22.22 incl. CRLF + member (2026-12-04) | pass 1.22.22 incl. CRLF + member (2026-12-04) |
| Offline mirror (`.yarnrc`, user `~/.yarnrc`, `.npmrc`, env; pruning) + `yarn add` + rollback | refused `redirect_yarn_classic_offline_mirror` in all four 1.22.22 (2026-11-28) | pass 1.7.0 incl. `--offline` (2026-12-04), 1.10.1 / 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-28) |
| Re-run idempotency + mode switch H→V→A→H→rollback | pass 1.22.22 (2026-12-04: re-run `applied` with `details.pinChanged: false`, lock unchanged) | pass 1.22.22 (2026-11-26) | pass (keeps vendored ownership) 1.22.22 (2026-11-26) |
| `get <name>` / `list` / `remove <name>` | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| git dep (alone / member git copy beside registry) | pass, skips `redirect_yarn_classic_git_skipped` 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass (git-only refuses `vendor_lock_entry_not_rewritable`) 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) |
| Merge flows (patch branch × `yarn add` branch, both orders; range-change conflict resolved by yarn's lock auto-merge) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) | n/a |
| Global (`-g`) | refused `global_scope_unsupported` 1.22.22 (2026-11-28) | refused (documented) | pass 1.22.22 (2026-11-28) |
| `file:` copies (dir, tarball) beside registry | pass 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass 1.22.22 (2026-11-28) | n/a |
| Interrupted runs (SIGKILL 20–500 ms; agent `apply` 2–80 ms + `repair`) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-12-02; apply finishes before a 2 ms kill) |
| `sha1-` integrity / `resolved` without `#sha1` / `yarn upgrade` after pin | pass 1.22.22 (2026-11-28; rollback writes canonical sha512 / #sha1) | pass 1.22.22 (2026-11-28; upgrade drop caught by `vendor --check`) | n/a |
| Credentials in `resolved` userinfo (#2445) | pass, nothing printed 1.22.22 (2026-12-02); rollback writes the canonical URL (known class) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) |
| `scan --prune` after `yarn remove` | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) |
| macOS / Windows | probes off; last results in history (run 31 / 18) | same | same |

## Backlog

1. #2511 follow-up: if fixed, check the warning/refusal fires for `packageManager: yarn@1.0`–`1.6.x` and stays silent on 1.7.0+, and that hosted mode is still offered.
2. `.yarnrc` `yarn-path` pointing at an old yarn 1.x with vendored wiring (another way the yarn version is knowable; #2511 context).
3. `resolutions` + workspaces on 1.7.0 / 1.9.4 (resolutions only covered single-project so far).
4. Mode switch H→V→A on 1.7.0 / 1.9.4 (a lock without `integrity`).
5. `get <uuid> --mode hosted` / `--mode vendored` on a workspace with CRLF.
6. `vex --grype-config` with a yarn project (needs grype; generic, low priority).
7. #691 (`agent:needs-human`): leave it alone unless a maintainer comments.

## Known non-bugs

Full list: `known-non-bugs/yarn-classic.md` (search it with `git grep`). The ones most likely to be re-filed:
- yarn 1.0.2–1.6.x install nothing (exit 0) for `file:` tarball lock entries (a yarn bug). The missing warning / docs for vendored mode is #2511, so don't re-file.
- Hosted rollback of a lock without `integrity` lines (yarn < 1.10) adds `integrity` lines; yarn 1.7 still installs it frozen.
- With a mock patch host, hosted pins count as hosted wiring only when `--patch-server-url` names it; rollback otherwise says "Manifest not found".
- Hosted mode refuses a yarn offline mirror (`redirect_yarn_classic_offline_mirror`) and skips `npm:` alias entries (`redirect_yarn_classic_alias_skipped`); both documented.
- Agent mode patches yarn-cache copies when `--cache-folder` is a non-hidden dir inside the project; keep harness caches outside the project.
- npm 7+ `npm install` in a yarn 1 project rewrites yarn.lock, so the frozen install still passes (#1629 context).
- yarn 1 `workspaces` ignore `!` patterns.
- Lock / ledger mixed merges fail closed (`vendor --check` / `rollback` exit 1); the remedy loop is the #1072 / #991 class.
- `yarn upgrade <pkg>` / an exact `yarn add <pkg>@<ver>` re-resolve and drop a hosted or vendored pin. socket-patch fails closed (`vendor --check` exit 1, vex omits).
- `vex --json` needs `--output`; `setup` and `scan --apply` were removed in v5 (use `--mode agent` + `apply`).
