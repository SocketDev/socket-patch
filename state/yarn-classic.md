[agent] Progress ledger for the scheduled Yarn classic (1.x) bug-hunt routine (label pm:yarn-classic).

Last run: 2026-12-30 (run 63), main `585a105` (unchanged since run 57), release v5.2.0, newest yarn classic 1.22.22 (no 1.x release since). Open `pm:yarn-classic` bughunt issues: #3122, #3012, #2967 (fix PR #2970 still open), #2910, #2511, #2341.

## Coverage matrix

H = hosted (`scan --mode hosted`), V = vendored (`scan --mode vendored`), A = agent (`scan --mode agent`, then `apply` after each fresh install; `setup` was removed in v5). Every cell runs: install, scan, fresh-checkout `yarn install --frozen-lockfile` on a cold cache, patched bytes loaded, `vex -O` attests `not_affected` naming `pkg:npm/left-pad@1.3.0`, `rollback`, then another fresh frozen install (unpatched). Local mock patch API (known-non-bugs "harness" lines). Linux only (probe workflows are switched off).

| workflow | H | V | A |
| --- | --- | --- | --- |
| Single dep, common path | pass 1.22.22 / 1.10.1 / 1.7.0 / 1.0.2 on `585a105` (2026-12-18); + repo e2e matrix 1.22.22 / 1.7.0 (2026-12-12) | pass 1.22.22 / 1.7.0 (2026-12-18), 1.7.0 BOM / 1.10.1 CRLF (2026-12-08); 1.0.2 / 1.6.0 (and `yarn-path` → 1.6.0) install nothing, no warning: #2511 | pass 1.22.22 / 1.7.0 (2026-12-18), 1.0.2 / 1.10.1 (2026-12-04) |
| `.yarnrc yarn-path` → yarn 1.6.0 release file (global 1.22.22) | pass 1.22.22 (2026-12-06) | fail #2511 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| devDependency + `--frozen-lockfile --production` | pass 1.22.22 (2026-12-06) | pass 1.22.22 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| `yarn check` / `--integrity` / `--verify-tree` after scan | pass 1.22.22, ws 1.9.4 (2026-12-06) | pass 1.22.22, ws 1.9.4 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| Workspaces (`^1.3.0` + `1.3.0` merged block; member on another version `~1.1.0` left alone) | pass ws+CRLF 1.22.22 / 1.7.0 (2026-12-18), 1.9.4 / 1.10.1 (2026-12-04) | pass 1.7.0 / 1.9.4 / 1.10.1 / 1.22.22 (2026-12-04); member-dir install: #691 | pass 1.7.0 / 1.9.4 / 1.10.1 / 1.22.22 (2026-12-04) |
| CRLF / BOM / CRLF+BOM yarn.lock (incl. workspace + member `file:` copy) | pass 1.22.22 ws+CRLF (2026-12-08), 1.7.0 / 1.9.4 (2026-12-04); `file:` shape vex = #2341 | pass 1.7.0 BOM / 1.10.1 CRLF (2026-12-08), 1.22.22 / 1.9.4 ws+CRLF (2026-12-04; rollback byte-for-byte) | pass 1.22.22, ws+CRLF 1.7.0 / 1.9.4 (2026-12-04) |
| `resolutions` forcing the patched version (single; ws with members on `~1.1.0` / `^1.2.0`; `**/left-pad`) | pass `**/` 1.22.22 (2026-12-08), ws 1.7.0 / 1.9.4 / 1.22.22 (2026-12-06), single 1.7.0 / 1.10.1 (2026-11-26) | pass same versions / dates as H | pass ws 1.7.0 / 1.9.4 / 1.22.22 (2026-12-06) |
| `npm:` alias (alias only / alias + direct / + CRLF / in a workspace member) | refused `redirect_yarn_classic_alias_skipped` 1.22.22 ws+CRLF (2026-12-08); standalone vex remedy: #2341 | pass 1.7.0 / 1.10.1 CRLF (2026-12-10), 1.22.22 ws+CRLF+member (2026-12-08) | pass 1.7.0 / 1.10.1 CRLF (2026-12-10), 1.22.22 incl. member (2026-12-04) |
| `--cwd` spellings vs a parent-dir `.yarnrc` mirror (#2887): abs / `.` / `..` / bare name / `../sub/..`; nested `sub/.yarnrc` ignored | pass 1.22.22 (2026-12-18); `--cwd <symlink to project>` misses the mirror: fail #2967 (also v5.1.0 / v5.2.0) | n/a | n/a |
| Offline mirror (`.yarnrc`, user `~/.yarnrc`, `.npmrc`, env; pruning) + `yarn add` + rollback | refused `redirect_yarn_classic_offline_mirror` 1.7.0 / 1.22.22 (2026-12-10; all four rc sources 2026-11-28) | pass 1.7.0 / 1.22.22 incl. pruning + `--offline` (2026-12-10), 1.10.1 (2026-11-26) | pass 1.7.0 / 1.22.22 (2026-12-10) |
| Re-run idempotency + mode switch H→V→A→H→rollback | pass 1.7.0 / 1.9.4 (2026-12-06, lock without `integrity`), 1.22.22 (2026-12-04) | pass 1.7.0 / 1.9.4 (2026-12-06), 1.22.22 (2026-11-26) | pass (keeps vendored ownership) 1.7.0 / 1.9.4 (2026-12-06) |
| `get <uuid> --mode X` on a CRLF workspace lock (sibling member on `~1.1.0`) | pass 1.22.22 (2026-12-06; CRLF kept, rollback byte-for-byte) | pass 1.7.0 / 1.22.22 (2026-12-06) | pass 1.22.22 (2026-12-06) |
| `get <name>` / `list` / `remove <name>` | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) | pass 1.22.22 (2026-11-26) |
| git dep (alone / member git copy beside registry) | pass, skips `redirect_yarn_classic_git_skipped` 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass (git-only refuses `vendor_lock_entry_not_rewritable`) 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) |
| Merge flows (patch branch × `yarn add` branch, both orders; range-change conflict resolved by yarn's lock auto-merge); `yarn add` on a pinned CRLF lock | pass 1.22.22 (2026-12-02); `yarn add` keeps pins + CRLF, re-scan pins the new dep 1.0.2 / 1.7.0 / 1.22.22 (2026-12-30) | pass 1.22.22 (2026-12-02) | n/a |
| Global (`-g`) | refused `global_scope_unsupported` 1.22.22 (2026-11-28) | refused (documented) | pass `~/.yarnrc` `prefix` (± `--global-folder`) 1.7.0 / 1.10.1 / 1.22.22: patched, vex `not_affected` (omits once unpatched), rollback (2026-12-26); 1.0.2 root / non-root default + `--global-folder` (2026-12-24) |
| `file:` copies (dir, tarball) beside registry | pass 1.22.22 (2026-11-28); standalone vex remedy: #2341 | pass 1.22.22 (2026-11-28) | n/a |
| Interrupted runs (SIGKILL 20–500 ms; agent `apply` 2–80 ms + `repair`) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-11-28) | pass 1.22.22 (2026-12-02; apply finishes before a 2 ms kill) |
| `sha1-` integrity / `resolved` without `#sha1` / `yarn upgrade` after pin | pass 1.22.22 (2026-11-28; rollback writes canonical sha512 / #sha1) | pass 1.22.22 (2026-11-28; upgrade drop caught by `vendor --check`) | n/a |
| Credentials in `resolved` userinfo (#2445) | pass, nothing printed 1.22.22 (2026-12-02); rollback writes the canonical URL (known class) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) |
| `scan --prune` after `yarn remove` | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) | pass 1.22.22 (2026-12-02) |
| Stale-patch check (#2515): `apply` / `apply --check` with alias, CRLF ws (version only in member), BOM; real version change; sibling sub-projects | n/a (hosted pins aren't manifest records) | n/a (vendored records skip the check) | pass single-project shapes 1.22.22 (2026-12-08); sibling `yarn.lock` sub-projects pass after #2632 (2026-12-12: no stale verdict / prune hint) |
| `yarn install --check-files` / `--force` after `apply` | n/a | n/a | pass 1.22.22 (2026-12-08; drift reported, re-applied) |
| Warm yarn cache (in-place frozen, fresh dir, plain `yarn install`) | pass 1.0.2 / 1.7.0 / 1.10.1 / 1.22.22 (2026-12-10) | pass 1.7.0 / 1.10.1 / 1.22.22 (2026-12-10); 1.0.2 = #2511 | n/a |
| Lock shapes: no trailing newline (LF / CRLF), `optionalDependencies`, stray `.yarnrc.yml` beside a v1 lock; per-line mixed CRLF/LF (pins + rollback normalize endings per block, frozen OK) | pass 1.22.22 (2026-12-10, mixed 2026-12-28) | pass 1.22.22 (2026-12-10) | pass optional / `.yarnrc.yml` 1.22.22 (2026-12-10) |
| `.yarnrc` `--modules-folder` / `.socket/blob/` legacy folder + `repair --offline` | n/a | n/a | pass 1.22.22 (2026-12-10) |
| Scoped package (`@isaacs/string-locale-compare`; + CRLF; + `npm:` alias of it; + `resolutions` plain / `**/`) | pass 1.0.2 / 1.10.1 (2026-12-14), resolutions 1.22.22 (2026-12-14), 1.22.22 CRLF, rollback byte-for-byte (2026-12-12); alias beside it: #2341 class | pass 1.7.0 / 1.10.1, resolutions 1.22.22 (2026-12-14), 1.22.22 incl. alias, 1.7.0 + `yarn add` re-save (2026-12-12) | pass 1.0.2 (2026-12-14), 1.22.22 incl. alias (2026-12-12) |
| Custom registry `resolved` with a path prefix (Artifactory-style) | pass 1.22.22 (2026-12-12; rollback needs `SOCKET_NPM_REGISTRY`, then byte-for-byte; documented) | pass 1.22.22, rollback byte-for-byte (2026-12-12) | n/a |
| BOM `package.json` (root + member) | pass 1.22.22 (2026-12-12) | pass 1.22.22 (2026-12-12) | pass 1.22.22 (2026-12-12) |
| Patched version only nested / `nohoist` / split unmerged blocks for one version | pass 1.22.22 (2026-12-12) | pass 1.22.22 (2026-12-12) | pass nested / nohoist 1.22.22 (2026-12-12) |
| `.yarnrc --modules-folder` | pass 1.22.22 (2026-12-12; vex reads nm2, refuses tampered bytes) | pass 1.22.22 (2026-12-12; tampered tree warns, attests from artifact by design) | pass 1.22.22 (2026-12-10) |
| Scoped hosted URL vs `.npmrc` scoped / always-auth tokens | pass 1.0.2 / 1.7.0 / 1.22.22: no registry token sent to the patch host (2026-12-12) | n/a | n/a |
| Two / three patched packages: one grant `forbidden`; partial `rollback <name>` (+ CRLF+BOM lock) | pass 1.22.22 / 1.7.0 (2026-12-14) | pass 1.22.22 / 1.7.0 / 1.10.1 (2026-12-14) | pass forbidden-grant 1.22.22 (2026-12-14) |
| #2593 superseded record (agent A, then hosted B): fresh frozen, `apply --check`, `apply`, vex, rollback | pass ws (pkg only in member) + CRLF 1.22.22 / 1.7.0 / 1.0.2 (2026-12-22); single 1.22.22 / 1.7.0 (2026-12-14) | n/a | (agent side of the same cell) |
| #2627 reference metadata (`npmPackageJson` + grant sha1, no tarball download) vs the download path | pass CRLF ws, plain + dep-adding 1.22.22 (2026-12-24); 1.0.2–1.22.22, same lock bytes both ways (2026-12-16); unlocked-dep remedy `yarn add` fails in a ws root: #2735 | n/a | n/a |
| Dependency-changing patch: adds (locked / unlocked), removes, changes a range; then rollback / `remove` | scan pass 1.22.22 (2026-12-16); rollback / remove keep the patched sub-map: fail #2910 (1.22.22, 1.7.0, v5.1.0 too) | untested (needs vendor-service mock) | n/a |
| Two patches of one release offered at once (older + newer uuid); re-scan after the newer is published; newer `forbidden` | pass 1.22.22 / 1.7.0: pins newest, re-scan repins A→B, fresh frozen + vex + rollback; forbidden newer keeps A (2026-12-20) | untested (needs vendor-service mock) | pass 1.22.22: newest applied, re-scan updates A→B (2026-12-20) |
| Workspace member linked from outside the project, mirror above the link target | not a bug: `cd member` never reads the root lock, `--cwd member` reads spelled parents (1.22.22, 2026-12-24) | n/a | n/a |
| Parent-`.yarnrc` `--modules-folder` under a symlinked `--cwd` | n/a | n/a | fail #3012 (1.22.22 / 1.7.0, v5.2.0 too, 2026-12-20): scan skips `package_not_installed`, rollback drops the record and leaves patched bytes, vex refuses |
| Corepack-managed yarn (`packageManager: yarn@1.22.22`, also `+sha512…`; `yarn@1.10.1` / `yarn@1.7.0`; `devEngines`-only: berry warning correct, 2026-12-28) | pass 1.22.22 incl. hash, 1.10.1, 1.7.0 (2026-12-26; no berry-risk warning with the pin) | pass 1.22.22 incl. hash (2026-12-26) | pass 1.22.22 incl. hash, 1.10.1, 1.7.0 (2026-12-26) |
| Project path with spaces + unicode (`w sp ü/pr oj ü`) | pass 1.22.22 / 1.7.0 (2026-12-26) | pass 1.22.22 / 1.7.0, rollback byte-for-byte (2026-12-26) | pass 1.22.22 / 1.7.0 (2026-12-26) |
| `socket.yml` policy on a ws / nested project (`ignorePackages`, `packages`, `minSeverity`, `maxNewPatches` 1 over 3 re-scans, `includePaths` / `ignorePaths` on members, `--max-new-patches`, PATH glob over members) | pass 1.22.22 (2026-12-28); `maxNewPatches` 1 over 3 re-scans (ws+CRLF 1.7.0, single ±CRLF 1.0.2), `minSeverity` + `ignorePackages`, `ignorePaths` 1.7.0 / 1.0.2 (2026-12-30); nested project under `ignorePaths`: fail #3122 | untested (needs vendor-service mock) | pass 1.22.22 (2026-12-28), `maxNewPatches` / `minSeverity` 1.7.0 ws+CRLF / 1.0.2 (2026-12-30); nested `ignorePaths` (`policy_shared_copy` note) |
| macOS / Windows | probes off; last results in history (run 31 / 18) | same | same |

## Backlog

1. #2967 / PR #2970 follow-up: once merged, re-run the symlinked `--cwd` mirror cell (link to the project, and to a directory between project and rc), plus a workspace member linked from inside the repo.
2. #3122 follow-up: when fixed, re-run the nested `ignorePaths` project (hosted root scan message, then the named-dir scan); check vendored builds the same message once a vendor-service mock exists.
3. #3012 follow-up: when fixed, re-run scan / apply / rollback / vex via `--cwd link` with a parent-rc modules folder (`--modules-folder` and `--install.modules-folder`).
4. #2910 follow-up: when fixed, re-run the dep-removing / range-changing / dep-adding rollback and `remove` cells on 1.22.22 and 1.7.0.
5. #2910 sibling check: npm `package-lock.json` / pnpm hosted rollback of a dependency-changing patch. Hand it over to npm / pnpm if it reproduces.
6. #2735 follow-up: when fixed, check the unlocked-dep remedy works when followed in a workspace root on 1.22.22 / 1.7.0 / 1.0.2 (`-W` vs `--dev`).
7. Vendor-service mock (see `tests/prebuilt_common`), then: vendored two-patch cell (older + newer uuid), vendored `socket.yml` `maxNewPatches` re-scans, vendored revert of dependency-changing patches.
8. #2511 follow-up: if fixed, check the warning/refusal fires for `packageManager: yarn@1.0`–`1.6.x` (incl. `+sha…`) and for `.yarnrc yarn-path` → a 1.0–1.6 release file, and stays silent on 1.7.0+.
9. #2341 follow-up: when fixed, re-run the git / `file:` / `npm:` alias (incl. scoped alias) shapes beside a pinned entry.
10. `yarn install --pure-lockfile` / `--prefer-offline` / `yarn autoclean` (`.yarnclean`) over hosted pins and agent-patched copies on 1.7.0 / 1.22.22.

## Known non-bugs

Full list: `known-non-bugs/yarn-classic.md` (search it with `git grep`). The ones most likely to be re-filed:
- yarn 1.0.2–1.6.x install nothing (exit 0) for `file:` tarball lock entries (a yarn bug). The missing warning / docs for vendored mode is #2511, so don't re-file.
- Hosted rollback of a lock without `integrity` lines (yarn < 1.10) adds `integrity` lines; yarn 1.7 still installs it frozen.
- With a mock patch host, hosted pins count as hosted wiring only when `--patch-server-url` names it; rollback otherwise says "Manifest not found".
- Hosted mode refuses a yarn offline mirror (`redirect_yarn_classic_offline_mirror`) and skips `npm:` alias entries (`redirect_yarn_classic_alias_skipped`); both documented. With a symlinked `--cwd` it misses a parent-dir mirror: that is #2967; the modules-folder walk is #3012. Note yarn itself reads the link's spelled parents under `yarn --cwd link` and the real parents under `cd link`.
- Agent mode patches yarn-cache copies when `--cache-folder` is a non-hidden dir inside the project; keep harness caches outside the project.
- Lock / ledger mixed merges fail closed (`vendor --check` / `rollback` exit 1); the remedy loop is the #1072 / #991 class.
- `yarn upgrade <pkg>` / an exact `yarn add <pkg>@<ver>` re-resolve and drop a hosted or vendored pin. socket-patch fails closed (`vendor --check` exit 1, vex omits).
- Scans run from a hoisted workspace member find nothing ("No packages found", exit 0, vendored included since ~v5.2). That's the one-project model: run from the root.
- With a mock patch host, `apply`'s `patch_superseded` skip needs `SOCKET_PATCH_SERVER_URL` naming the mock (else hash mismatch). Harness artifact.
- `vex --json` needs `--output`; `setup` and `scan --apply` were removed in v5 (use `--mode agent` + `apply`).
