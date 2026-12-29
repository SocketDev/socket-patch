[agent] Progress ledger for the scheduled npm bug-hunt routine (label pm:npm).

Last run: 2026-12-29, main `585a105` (unchanged since 12-18), release v5.2.0, newest npm 12.2.3 (next-11 11.21.3, next-10 10.9.11); Node 26.15.1 bundles 11.21.3.

Open npm bughunt issues: #2275, #2304, #2358, #2379, #2502, #2609, #2731, #2895, #2984, #3073, #3089 (also tracked: #2341, #2423, #2562, #2676, #3057). `#N` without (open) is closed. 

## Coverage matrix

Linux, real npm installs, local API mock. "Cycle" = scan → `npm ci` (patched) → `vex` → re-scan no-op → `rollback` byte-exact → `npm ci` unpatched. Cells before 2026-11-11 count as untested for the release.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common-path cycle, npm 12.2.3 / Node 22; Node 26.15.1 + alias | pass (2026-12-17; Node 26 12-28) | pass (same) | pass (same) |
| Common-path cycle, npm 10.9.9; 10.9.11 on Node 22.23.5, 18.20.8 and 20.20.2 | pass (10.9.11 2026-12-14; Node 20 12-15) | pass (10.9.11 Node 22 2026-12-17) | pass (10.9.11 Node 22 2026-12-17) |
| `omit-lockfile-registry-resolved=true` + `npm install` (8.19.4 / 10.9.9 / 11.21.3 / 12.2.3) | n/a | **fail #2562** (open; #2331 closed as its duplicate 2026-12-15) | warned (#1871, documented); remedy it names is #2331 |
| Common-path cycle, npm 11.21.3 (Node 22; Node 24.24.0; Node 26.15.1 + alias to scoped) | pass (2026-12-16; Node 24 12-14; Node 26 12-27) | pass (same) | pass (same) |
| Global agent (`scan -g`, `--mode agent`, `vex -g`, `rollback -g`; hosted refused), 12.2.3 / 10.9.11; version move; `vex -g` in a project with an unpatched copy | pass (2026-12-27; post-move `apply -g` exit 1 by design); **#2502** (open) | n/a | refused as documented (2026-12-27) |
| `.npmrc` `registry=` mirror (12.2.3 / 10.9.11); `replace-registry-host=always` (12.2.3); `min-release-age=7` with `npm ci` / `npm install` / `install <new dep>`; `before=` alone and beside it (12.2.3) | n/a | min-release-age pass (2026-12-27); `before=` pass (12-29) | pass; `before=` 12-29; mirror rollback URL is #2367; `always` warned (2026-12-27) |
| Common-path cycle, npm 7.24.2 (v2 lock) | pass (2026-12-16) | pass (2026-12-16) | pass (2026-12-16; alias warns `redirect_npm_legacy_alias_client`, 11-27) |
| Common-path cycle, npm 9.9.4 (v3 lock) | pass (2026-12-18, `585a105`) | pass (2026-12-18) | pass (2026-12-18) |
| Common-path cycle, npm 8.19.4 (v2 lock) | pass (2026-12-16) | pass (2026-12-16) | pass (2026-12-16) |
| Common-path cycle, npm 6.14.18 (v1 lock; shrinkwrap-only v1 12-28) | pass (2026-12-18; sw 12-28) | refused exit 1 (2026-12-18; documented; `Some(1)` wording #2732 not planned) | warned `redirect_npm_legacy_client`, cold-cache EINTEGRITY (documented, 2026-12-18) |
| Patch mirror (`SOCKET_PATCH_MIRROR_URL`, #2180); v2 locks (legacy `dependencies` pinned too) | n/a | pass 10.9.9 (2026-12-04); 8.19.4 v2 (12-07) | pass 12.2.3, 6 pins; no mirror → withheld (`redirect_pin_on_unconfigured_host`) (2026-12-18) |
| Workspaces, root scan, 2 members, nested copy in a member (npm 12.2.3; 11.21.3); object form `workspaces.packages` | pass (2026-12-15; object 12-28) | pass (same) | pass (same) |
| Workspaces: `npm install` / `uninstall -w <member> <dep>` over pins, 12.2.3 | n/a | pass (2026-12-10; same-version install drops the pin, known non-bug) | pass (2026-12-11) |
| Stale skip (#2515), member nested at another version (`npm ci -w b` / `-w a`), 12.2.3 | pass (2026-12-10) | n/a | n/a |
| Workspaces: member dir (unhoisted copy), root cycle on a nested member copy | agent pass (2026-11-27) | member refused, root pass (2026-11-27) | member `redirect_workspace_lockfile_elsewhere`, root pass (2026-11-27) |
| Dual lock (shrinkwrap + package-lock), 10.9.9 / 12.2.3 | pass 12.2.3 (2026-12-16, rollback both exact) | pass (2026-12-16, both locks byte-exact) | pass (2026-12-16) |
| Dual lock one-sided drift (npm 10 updates only the shrinkwrap; npm 12 only package-lock) | npm 12 installed pass (12-16); **lockfile-only fail #2895** | npm 10 fail-closed (11-27); **npm 12 #2895**; npm 10/11 version move **fail #3089** (12-25/26) | scan: npm 10 fail-closed (11-27), **npm 12 #2895**; version move: **fail #3073** (10.9.9 / 11.21.3 / 12.2.3, 12-24) |
| npm 12 `allow-remote=root` / `allowScripts` (#1595) / `allow-file` (#969) | n/a | `allowScripts` pass (12-06; pinned approval warned, documented); `allow-file` pass (2026-12-07) | `allow-remote=root` warned, EALLOWREMOTE documented (2026-11-27/12-06); `allowScripts` pass 12.2.3 (2026-12-06) |
| `overrides` (flat, `$ref`; nested `{parent: {dep}}`; alias / URL target #1965 before 11-11), fresh `npm ci` and `npm install` | n/a | pass 12.2.3 (2026-11-27; nested 2026-12-15) | pass 12.2.3 (2026-11-27; nested 2026-12-15) |
| Aliases + scoped (`lp@npm:left-pad`, `@tootallnate/once`), 12.2.3; two nested copies under an aliased and a plain parent + root alias (8.19.4 v2 incl. legacy mirror; npm 6 v1 hosted) | pass (2026-11-26; nested 2026-12-15) | pass (same) | pass (same; npm 6 cold EINTEGRITY documented) |
| Alias to a scoped package (`once2@npm:@tootallnate/once@2.0.0`) + `left-pad`, 12.2.3 and 8.19.4 (v2); `npm ls --all` clean on npm 10/11/12 | pass (2026-12-18) | pass (2026-12-18) | pass (2026-12-18; 8.19.4 warns `redirect_npm_legacy_alias_client`) |
| Platform-only optional deps (`os` / `libc` / `cpu`, `npm ci --libc=musl` / `--cpu=arm64`), 12.2.3 | lockfile-only skip, `vex` omits (2026-12-20) | pass (flags kept, each filter installs patched; 2026-12-20) | pass (same, 2026-12-20) |
| Workspace at a path with spaces + unicode (`proj ü x/packages/my app é`), 12.2.3, root cycle; project reached through a symlinked dir, rollback via `--cwd` | pass (2026-12-05; symlink 2026-12-15) | pass (same) | pass (same) |
| Bundled deps (#1618); `hasShrinkwrap` nested (#753); dev bundle + `npm ci --omit=dev` | pass (2026-12-15) | refused loudly exit 1; `vex` withholds (2026-12-07) | warned; `vex` wording #2341 (2026-12-07) |
| Lock layout CRLF / BOM+CRLF / tab; CRLF-shebang bins (#1756), 12.2.3 | bins pass (2026-12-06) | layouts pass (11-27); bins (12-06) | same |
| Unreadable vendor ledger (merge conflict in `state.json`) | n/a | **fail #2275** (open; 2026-12-18: `vendor` remedy fixed, `vex` / `repair` still loop) | n/a |
| `--vex` on a failed `apply`/`scan`, relative `--cwd`, 12.2.3 | pass (12-17) | n/a | n/a |
| `--cwd` spellings (abs / relative / `.` / `..`) from an npm 12 workspace member (24b6083) | n/a | n/a | same result for every spelling (2026-12-17; member-dir known non-bug) |
| Mode switching hosted → vendored → agent → hosted → vendored → rollback (12.2.3); vendored → agent → vendored (10.9.9); workspaces (8.19.4 / 12.2.3) | **fail #2304** (open; re-checked 2026-12-18) | pass; hosted → vendored ledger (e736c27) 2026-12-16 | pass (2026-11-28) |
| v3 pins then npm 6.14.18 `npm install` (rewrites a v1 lock) | n/a | pass (2026-12-13; `vex` fails closed `vendor_unwired`, rollback cleans) | pins dropped, known non-bug (`.npmrc` left, rollback exit 1) |
| Version move onto another patched version (up, down, `npm dedupe`), 12.2.3 / 10.9.9 / 8.19.4 v2 | n/a | **fail #2984** (2026-12-20; workspace `-w b` same key too, 12-22; a move to a new lock key retires). To an unpatched version: pass (12-19) | pass 12.2.3 (2026-12-20) |
| `install-strategy=linked` + workspaces; `nested` / `shallow`, 12.2.3 | pass (linked 12-20; nested/shallow 12-21) | pass (same; `npm ci --prefix` from the parent 12-21) | pass (same) |
| Agent CI path: commit `.socket/`, fresh clone, `npm ci`, `apply --offline`, `vex --offline`; blobs deleted → `repair`, 12.2.3 | pass (2026-12-21) | n/a | n/a |
| v4 `postinstall` hook (`apply --silent --ecosystems npm`) on `npm ci`, npm 10.9.9 / 11.21.3 / 12.2.3; left in a hosted / vendored project, no `.socket/`, empty manifest | pass (2026-12-21) | pass, `npm ci` exit 0 (2026-12-21) | pass, `npm ci` exit 0 (2026-12-21) |
| `get <CVE>` in each mode; `node_modules` itself a symlink to a cache dir; mixed-case name `JSONStream@1.3.5`, 12.2.3 | pass (2026-12-21) | pass (2026-12-21) | pass (2026-12-21) |
| `npm prune` / `install --prefer-dedupe`; `npm ci --offline` / `--prefer-offline`, warm and cold cache, 12.2.3; hosted `npm install` over a live tree (10.9.9 / 12.2.3), `--package-lock-only <dep>` | n/a | pass (2026-12-19; cold ENOTCACHED is npm's) | pass (2026-12-19; install / plo 12-23) |
| Patch service failures (tarball 500; `forbidden` grant / view 500), 12.2.3 | n/a | pass (12-13; exit 1) | pass (12-13) |
| `show` / `report --dry-run`; `npm audit` / `sbom` / `outdated` / `ls` over pins, 12.2.3 | pass (2026-12-26) | pass (show 12-26; audit etc. 12-28) | pass (same) |
| Interrupted runs (SIGKILL at a `rename()` / `unlink()`, LD_PRELOAD shim), 12.2.3 | `apply` killed between two files: re-`apply` / `rollback` pass (12-29) | first scan killed before `state.json`: `rollback` / `remove` / `apply` don't replay the journal **#2535** (open, npm comment 12-28); killed `rollback` re-runs clean; `vendor --revert` / `remove` killed mid-delete re-run clean, lock byte-exact (12-29) | killed between `.npmrc` and lock: re-scan recovers; `rollback` leaves `allow-remote=all` (#2764) (12-28); `rollback` killed between `.npmrc` delete and lock: re-run restores, stage file left (#2337) (12-29) |
| Crawl: hidden reify leftovers `node_modules/.left-pad-XXXX`, `.cache/**/node_modules` copies; dangling `yarn.lock` / `pnpm-lock.yaml` / `npm-shrinkwrap.json` links in a git repo, 12.2.3 | pass, hidden skipped (2026-12-28) | dangling links pass (12-28; npm 10.9.11 12-29) | dangling links pass (12-28; 10.9.11 12-29) |
| v3 lock rewritten as v2 after pinning (npm 7.24.2 `npm install`; 12.2.3 `--lockfile-version=2`), then `rollback` | n/a | **fail #2358** (open; re-checked 2026-12-12 on `c93ae85`: rollback leaves the patched mirror integrity). v2 from the start: pass (2026-11-29) | pass 12.2.3 (2026-11-29) |
| `file:./libs/a` dir dep with a nested dep (12.2.3 v3; 8.19.4 v2; npm 6 consumer); `install-links=true` 12.2.3 | pass (2026-11-30; install-links 2026-12-18) | pass (same) | pass (same; a pre-existing `.npmrc` keeps `allow-remote=all`, documented) |
| No lock at all (`.npmrc` `package-lock=false`), 12.2.3 / 8.19.4 | n/a | **fail #2379** (open) | `redirect_npm_no_lockfile`, no hint at the setting (#2379) |
| `npm update` / `npm audit fix` over pins, 12.2.3 | n/a | pins dropped (known non-bug); `vex` / `--check` fail closed, re-scan rewires (11-30) | known non-bug |
| npm 12 `allow-remote` from env or project `.npmrc` none/root/CRLF, inline `;`/`#` comments, quoted values, spacing; symlinked `.npmrc` (not written, warned) | n/a | n/a | pass 12.2.3 (2026-12-01; spellings 12-23) |
| npm 11.21.3 `npm install --save-exact <dep>` / `npm shrinkwrap` over pins | n/a | pass / known non-bug (2026-12-01; shrinkwrap: `vex_npm_shrinkwrap_only`, rollback refuses with rename hint) | pass / known non-bug (2026-12-03) |
| Git dep (`github:` spec) beside a registry dep on an npm 10.9.9 v3 / 8.19.4 v2 lock | pass 10.9.9 / 8.19.4 (2026-12-06; both copies patched, `vex`, rollback) | pass (2026-12-01; git copy refused `vendor_lock_entry_not_rewritable`) | pass (2026-12-01; git copy warned) |
| Aliased git dep (`lp: github:left-pad…`) beside registry `left-pad@1.3.0`, 12.2.3 | pass (both copies patched) | pass (git copy refused, `vex` exit 1) | scan pass; standalone `vex` says "No patches … run scan" exit 2 (#2341) |
| Credentials in lock URLs (#2445): token in a git dep `resolved` (npm 10.9.9 / 12.2.3 write it verbatim), userinfo in a registry `resolved` | pass (2026-12-03) | **fail #2676** (open; #2476 closed as its duplicate 2026-12-15) | pass (2026-12-03; rollback restores the registry URL without its userinfo) |
| `dev` / `optional` / `peer` / `devOptional` flags kept; `npm ci --omit=dev|optional|peer`, 12.2.3 | stale skip pass (12-10) | pass (12-10) | pass (12-14; `--omit=peer` documented) |
| Stale-patch skip, single project: dev copy omitted by `npm ci --omit=dev`/`--only=prod` (v1 / v2 / v3 lock), aliased dev copy, shrinkwrap only, lockfile-only checkout | v2 / v3 / alias / shrinkwrap / lockfile-only pass (2026-12-09); **v1 lock fail #2609** | n/a | n/a |
| BOM root `package.json`, all modes + `vex` + rollback; BOM in bundled copy + bundling parent (19f77cf), 12.2.3 | pass (2026-12-11) | pass; scan totals #2669 (2026-12-11) | pass; scan totals #2669 (2026-12-11) |
| Stale rule (#2576 fix): shrinkwrap-only sub-project; leftover package-lock; root `.socket` over sibling sub-projects (lock / shrinkwrap / deep / unicode path) | pass (2026-12-20; a `.tools/` sibling is not crawled, documented) | n/a | n/a |
| socket.yml (12.2.3): `ignorePackages`/`packages` over an alias; `ignorePaths`/`includePaths` (`policy_shared_copy`); `enabled: false` + `--prune`; `--max-new-patches 1`; filters added after pins (retained) | pass (12-22/23); retained counted "left to patch" #2304 (12-23) | same | same |
| Project patch: npm 12.2.3 `npm patch` (v4 lock) / `patch-package` file (10.9.9) over a Socket patch | skip `user_patch_conflict`; `vex` remedy loops **#2731** (2026-12-15) | refused `user_patch_conflict` exit 1; consent wires (2026-12-12) | pass (2026-12-13) |
| `remove` one of two patches; clone under `* text eol=crlf`, 12.2.3 | pass (12-14) | pass (12-14) | pass (12-14) |
| Lock symlink `package-lock.json -> locks/…` (no manifest there), 12.2.3 / 10.9.11 | n/a | **#3057** (12-29 comment) | **#3057**: `.npmrc` in `locks/`, npm 12 EALLOWREMOTE |
| Stale `yarn.lock` beside `package-lock.json` (12-29) | n/a | Yarn backend, warned; `npm ci` drops it, fails closed | rollback leaves `yarn.lock` (#2987) |

## Backlog

1. Re-check open issues when main moves (next re-triage oldest-first: #2275, #2304; main unchanged since their 12-18 re-check).
2. Lone `package-lock.json` with no `package.json` (`backup/`), no symlink: scanned as a project? hosted writes `.npmrc` there?
3. Read-only `package-lock.json` (mode 0444) and a lock owned by another user: mode kept after hosted / vendored rewrite and rollback?
4. Live API purl case for `JSONStream` (a lowercased purl fails every mode); file only if the live service sends it.
5. `vex -g` + `--product` vs global-only packages after #2502 is fixed.
6. `npm audit signatures` (blocked: sigstore TUF); Grype / Trivy `%40scope` match (blocked: their DB hosts are refused).
7. Corepack `packageManager: npm@<ver>` vs the npm on PATH, hosted (low value).

Mock tip: ~120-line Python `http.server` org-API mock (batch, by-package, by-cve, view with base64 `blobContent`, blob, POST `patches/package` → granted tarball URL + sha512, tarball route; git-sha256 keys; gzip `mtime=0`). Pass `--api-url --api-token --org --patch-server-url` on EVERY command; `vex` output is `-O`. Kill shim: LD_PRELOAD `rename*`/`unlink*` wrapper, SIGKILL when the target contains `$KILL_ON` / `$KILL_UNLINK`.

## Known non-bugs

Full list: `known-non-bugs/npm.md` (search it with `git grep`). Most likely to be re-filed:
- A bare `scan` after `rollback` re-pins in hosted mode (v5 default for a project with no state).
- npm itself drops a hosted pin on `npm update` / `npm install <pkg>@<same ver>`; `vex` then refuses and a re-scan re-pins.
- `vex` / `list` / `scan` / `apply` from a workspace member dir see nothing when the lock and `.socket/` are at the root (cwd-scoped).
