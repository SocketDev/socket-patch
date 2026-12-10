[agent] Progress ledger for the scheduled Yarn classic (1.x) bug-hunt routine (label pm:yarn-classic).

Last run: 2026-12-10 (run 53), main `331865b` (v5.2.0 + 35 commits incl. #2593 superseded-record apply, #2594 legacy blob remedy, #2567 vendored prerelease names), release v5.2.0, newest yarn classic 1.22.22 (no 1.x release since). Open `pm:yarn-classic` bughunt issues: #2511 and #2341 (both still reproduce on `331865b`), #691 (`agent:needs-human`). #2625 (enhancement, not bughunt) is open too.

## Coverage matrix

H = hosted (`scan --mode hosted`), V = vendored (`scan --mode vendored`), A = agent (`scan --mode agent`, then `apply` after each fresh install; `setup` was removed in v5). Every cell runs: install, scan, fresh-checkout `yarn install --frozen-lockfile` on a cold cache, patched bytes loaded, `vex -O` attests `not_affected` naming `pkg:npm/left-pad@1.3.0`, `rollback`, then another fresh frozen install (unpatched). Local mock patch API (see known-non-bugs "Run-53 harness"). Linux only (probe workflows are switched off). CI's `yarn-classic` legs (1.0.2, 1.6.0, 1.7.0, 1.9.4, 1.10.1, 1.22.22) are green on the 2026-12-10 nightly.

| workflow | H | V | A |
| --- | --- | --- | --- |
| Single dep, common path | pass 1.22.22 (2026-12-10), 1.0.2 (2026-12-08), 1.10.1 (2026-12-04), 1.7.0 (2026-12-02) | pass 1.22.22 (2026-12-10), 1.7.0 BOM / 1.10.1 CRLF (2026-12-08); 1.0.2 / 1.6.0 (and `yarn-path` → 1.6.0) install nothing, no warning: #2511 | pass 1.22.22 (2026-12-10), 1.0.2 / 1.10.1 (2026-12-04) |
| `.yarnrc yarn-path` → yarn 1.6.0 release file (global 1.22.22) | pass 1.22.22 (2026-12-06) | fail #2511 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| devDependency + `--frozen-lockfile --production` | pass 1.22.22 (2026-12-06) | pass 1.22.22 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| `yarn check` / `--integrity` / `--verify-tree` after scan | pass 1.22.22, ws 1.9.4 (2026-12-06) | pass 1.22.22, ws 1.9.4 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| Workspaces (`^1.3.0` + `1.3.0` merged block; member on another version `~1.1.0` left alone) | pass 1.7.0 / 1.9.4 / 1.10.1 (2026-12-04), 1.22.22 (2026-12-02) | pass 1.7.0 / 1.9.4 / 1.10.1 (2026-12-04), 1.22.22 (2026-12-02); member-dir install: #691 | pass 1.7.0 / 1.9.4 / 1.10.1 (2026-12-04), 1.22.22 (2026-12-02) |
| CRLF / BOM / CRLF+BOM yarn.lock (incl. workspace + member `file:` copy) | pass 1.22.22 ws+CRLF (2026-12-08), ws+CRLF 1.7.0 / 1.9.4 (2026-12-04); `file:` shape vex = #2341 | pass 1.7.0 BOM / 1.10.1 CRLF (2026-12-08), 1.22.22, ws+CRLF 1.7.0 / 1.9.4 (2026-12-04; rollback byte-for-byte) | pass 1.22.22, ws+CRLF 1.7.0 / 1.9.4 (2026-12-04) |
| `resolutions` forcing the patched version (single; + workspaces with members on `~1.1.0` / `^1.2.0`; nested `**/left-pad`) | pass `**/` 1.22.22 (2026-12-08), ws 1.7.0 / 1.9.4 / 1.22.22 (2026-12-06), single 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass `**/` 1.22.22 (2026-12-08), ws 1.7.0 / 1.9.4 / 1.22.22 (2026-12-06), single 1.7.0 / 1.10.1 / 1.22.22 (2026-11-26) | pass ws 1.7.0 / 1.9.4 / 1.22.22 (2026-12-06) |
| `npm:` alias (alias only / alias + direct / + CRLF / in a workspace member) | refused `redirect_yarn_classic_alias_skipped` 1.22.22 ws+CRLF (2026-12-08); standalone vex remedy: #2341 | pass 1.7.0 / 1.10.1 CRLF (2026-12-10), 1.22.22 ws+CRLF+member (2026-12-08) | pass 1.7.0 / 1.10.1 CRLF (2026-12-10), 1.22.22 incl. member (2026-12-04) |
| Offline mirror (`.yarnrc`, user `~/.yarnrc`, `.npmrc`, env; pruning) + `yarn add` + rollback | refused `redirect_yarn_classic_offline_mirror` 1.7.0 / 1.22.22 (2026-12-10; all four rc sources 2026-11-28) | pass 1.7.0 / 1.22.22 incl. pruning + `--offline` (2026-12-10), 1.10.1 (2026-11-26) | pass 1.7.0 / 1.22.22 (2026-12-10) |
| Re-run idempotency + mode switch H→V→A→H→rollback | pass 1.7.0 / 1.9.4 (2026-12-06, lock without `integrity`), 1.22.22 (2026-12-04: re-run `applied`, `pinChanged: false`) | pass 1.7.0 / 1.9.4 (2026-12-06), 1.22.22 (2026-11-26) | pass (keeps vendored ownership) 1.7.0 / 1.9.4 (2026-12-06) |
| `get <uuid> --mode X` on a CRLF workspace lock (sibling member on `~1.1.0`) | pass 1.22.22 (2026-12-06; CRLF kept, rollback byte-for-byte) | pass 1.7.0 / 1.22.22 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| `get <name>` / `list` / `remove <name>` | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| git dep (alone / member git copy beside registry) | pass, skips `redirect_yarn_classic_git_skipped` 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass (git-only refuses `vendor_lock_entry_not_rewritable`) 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) |
| Merge flows (patch branch × `yarn add` branch, both orders; range-change conflict resolved by yarn's lock auto-merge) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) | n/a |
| Global (`-g`) | refused `global_scope_unsupported` 1.22.22 (2026-11-28) | refused (documented) | pass 1.22.22 (2026-11-28) |
| `file:` copies (dir, tarball) beside registry | pass 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass 1.22.22 (2026-11-28) | n/a |
| Interrupted runs (SIGKILL 20–500 ms; agent `apply` 2–80 ms + `repair`) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-12-02; apply finishes before a 2 ms kill) |
| `sha1-` integrity / `resolved` without `#sha1` / `yarn upgrade` after pin | pass 1.22.22 (2026-11-28; rollback writes canonical sha512 / #sha1) | pass 1.22.22 (2026-11-28; upgrade drop caught by `vendor --check`) | n/a |
| Credentials in `resolved` userinfo (#2445) | pass, nothing printed 1.22.22 (2026-12-02); rollback writes the canonical URL (known class) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) |
| `scan --prune` after `yarn remove` | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) |
| Stale-patch check (#2515): `apply` / `apply --check` with alias, CRLF ws (version only in member), BOM; real version change; sibling sub-projects | n/a (hosted pins aren't manifest records) | n/a (vendored records skip the check) | pass single-project shapes 1.22.22 (2026-12-08); sibling `yarn.lock` sub-projects: #2576 (npm's issue, commented) |
| `yarn install --check-files` / `--force` after `apply` | n/a | n/a | pass 1.22.22 (2026-12-08; drift reported, re-applied) |
| Warm yarn cache (in-place frozen, fresh dir, plain `yarn install`) | pass 1.0.2 / 1.7.0 / 1.10.1 / 1.22.22 (2026-12-10) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-12-10); 1.0.2 = #2511 | n/a |
| Lock shapes: no trailing newline (LF / CRLF), `optionalDependencies`, stray `.yarnrc.yml` beside a v1 lock | pass 1.22.22 (2026-12-10) | pass 1.22.22 (2026-12-10) | pass optional / `.yarnrc.yml` 1.22.22 (2026-12-10) |
| `.yarnrc` `--modules-folder` / `.socket/blob/` legacy folder + `repair --offline` | n/a | n/a | pass 1.22.22 (2026-12-10) |
| macOS / Windows | probes off; last results in history (run 31 / 18) | same | same |

## Backlog

1. #2511 follow-up: if fixed, check the warning/refusal fires for `packageManager: yarn@1.0`–`1.6.x` (incl. `+sha…` suffixes) and for `.yarnrc yarn-path` → a 1.0–1.6 release file, stays silent on 1.7.0+, and that hosted mode is still offered.
2. #2576 follow-up: when fixed, re-run the yarn.lock sibling sub-project repro (app1 lock-only 1.3.0, app2 installed 1.2.0) and the single-project shapes.
3. #2593 superseded-record path with yarn: agent record of patch A, then a hosted scan wiring a newer patch B (needs a two-uuid mock), then `apply` / `apply --check` / vex on a fresh frozen install.
4. `engines.yarn` / `.yarnrc yarn-path` in a workspace member (does the vendored wiring respect a member-level rc?).
5. Hosted / vendored on a custom-registry `resolved` URL with a path prefix (Artifactory-style), incl. rollback.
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
- A `resolutions` key that starts with a workspace member name (`"a/left-pad"`) is ignored by yarn 1 but leaves an orphan block; scan pins it and vex names a version nothing installs (harmless).
- Scans run from a hoisted workspace member find nothing ("No packages found", exit 0, vendored included since ~v5.2). That's the one-project model: run from the root.
- `vex --json` needs `--output`; `setup` and `scan --apply` were removed in v5 (use `--mode agent` + `apply`).
