[agent] Progress ledger for the scheduled npm bug-hunt routine (label pm:npm).

Last run: 2026-12-17, main `7b4cb80` (v5.2.0 + 138 commits), release v5.2.0, newest npm 12.2.3 (next-11 11.21.3, next-10 10.9.11).

Per-run notes: `entries/npm/`. Open npm bughunt issues: #2275, #2304, #2358, #2379, #2502, #2609, #2731, #2895 (also tracked: #2341 shared `vex` wording, #2423, #2562, #2676 non-bughunt). Every `#N` below is closed unless marked open.

## Coverage matrix

Linux unless noted. Every cell is a real npm install against a local mock of the patch API. "Cycle" = scan → fresh `npm ci` (patched) → `vex` → re-scan no-op → `rollback` byte-exact → `npm ci` unpatched. Cells last run before 2026-11-11 count as untested for the release (INSTRUCTIONS "Release focus").

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common-path cycle, npm 12.2.3 / Node 22 | pass (2026-12-17, `7b4cb80`) | pass (2026-12-17) | pass (2026-12-17) |
| Common-path cycle, npm 10.9.9; 10.9.11 on Node 22.23.5, 18.20.8 and 20.20.2 | pass (10.9.11 2026-12-14; Node 20 12-15) | pass (10.9.11 Node 22 2026-12-17) | pass (10.9.11 Node 22 2026-12-17) |
| `omit-lockfile-registry-resolved=true` + `npm install` (8.19.4 / 10.9.9 / 11.21.3 / 12.2.3) | n/a | **fail #2562** (open; #2331 closed as its duplicate 2026-12-15) | warned (#1871, documented); remedy it names is #2331 |
| Common-path cycle, npm 11.21.3 (Node 22; Node 24.24.0) | pass (2026-12-16; Node 24 12-14) | pass (same) | pass (same) |
| Common-path cycle, npm 7.24.2 (v2 lock) | pass (2026-12-16) | pass (2026-12-16) | pass (2026-12-16; alias warns `redirect_npm_legacy_alias_client`, 11-27) |
| Common-path cycle, npm 9.9.4 (v3 lock) | pass (2026-12-13) | pass (2026-12-13) | pass (2026-12-13) |
| Workspaces, npm 7.24.2 v2 lock, hoisted 1.3.0 + nested 1.1.3 in a member | n/a | pass (2026-12-13) | pass (2026-12-13) |
| Common-path cycle, npm 8.19.4 (v2 lock) | pass (2026-12-16) | pass (2026-12-16) | pass (2026-12-16) |
| Common-path cycle, npm 6.14.18 (v1 lock) | pass (2026-12-12) | refused exit 1 (2026-12-12; message says `Some(1)`, #2732 closed not planned) | pass warm cache (2026-12-13); cold-cache EINTEGRITY + `redirect_npm_legacy_client` (documented, 11-27) |
| Patch mirror (`SOCKET_PATCH_MIRROR_URL`, #2180) | n/a | pass 10.9.9 (2026-12-04; takeover, cycle) | pass 12.2.3 (2026-12-05) |
| Workspaces, root scan, 2 members, nested copy in a member (npm 12.2.3; 11.21.3) | pass (2026-12-15) | pass (2026-12-15) | pass (2026-12-15) |
| Workspaces: `npm install` / `uninstall -w <member> <dep>` over pins, 12.2.3 | n/a | pass (2026-12-10; same-version install drops the pin = known non-bug) | pass (2026-12-11; same) |
| Stale skip (#2515), workspace member nested at another version (`npm ci -w b` / `-w a` / `--include-workspace-root`), 12.2.3 | pass (2026-12-10) | n/a | n/a |
| Workspaces: member dir (unhoisted copy), root cycle on a nested member copy | agent pass (2026-11-27) | member refused, root pass (2026-11-27) | member `redirect_workspace_lockfile_elsewhere`, root pass (2026-11-27) |
| Workspaces: hidden `.github/actions/x` + `build/y` members, 12.2.3 | pass (2026-11-28) | pass (2026-11-28) | pass (2026-11-28) |
| Dual lock (shrinkwrap + package-lock), 10.9.9 / 12.2.3 | pass 12.2.3 (2026-12-16, rollback both exact) | pass (2026-12-16, both locks byte-exact) | pass (2026-12-16) |
| Dual lock one-sided drift: npm 10 updates only the shrinkwrap; npm 12 updates only package-lock (stale or broken shrinkwrap npm 12 never reads) | npm 12 installed: pass (12-16); **npm 12 lockfile-only: fail #2895** (stale verdict from the shrinkwrap, prune drops a live record; v5.2.0 says not found; comment 2026-12-17) | npm 10 fail-closed pass (11-27); **npm 12 fail #2895** (open; exit 1, `npm install` remedy loops) | npm 10 fail-closed pass (11-27); **npm 12 fail #2895** (skip + "Nothing left to patch") |
| npm 12 `allow-remote=root` / `allowScripts` (#1595) / `allow-file` (#969) | n/a | `allowScripts` pass 12.2.3 (2026-12-06; version-pinned approval warned, documented); `allow-file` none/root from `.npmrc`, env, user config + rollback pass 12.2.3 (2026-12-07) | `allow-remote=root` warned, EALLOWREMOTE documented (2026-11-27/12-06); `allowScripts` pass 12.2.3 (2026-12-06) |
| `overrides` (flat, `$ref`; nested `{parent: {dep}}`; alias / URL target #1965 before 11-11), fresh `npm ci` and `npm install` | n/a | pass 12.2.3 (2026-11-27; nested 2026-12-15) | pass 12.2.3 (2026-11-27; nested 2026-12-15) |
| Aliases + scoped (`lp@npm:left-pad`, `@tootallnate/once`), 12.2.3; two nested copies under an aliased and a plain parent + root alias (8.19.4 v2 incl. legacy mirror; npm 6 v1 hosted) | pass (2026-11-26; nested 2026-12-15) | pass (same) | pass (same; npm 6 cold EINTEGRITY documented) |
| Alias `lp@npm:left-pad` on an npm 7.24.2 v2 lock (legacy mirror node); npm 6.14.18 cold `npm ci` of the vendored lock | pass (2026-12-05) | pass (2026-12-05) | pass (2026-12-05) |
| Workspace at a path with spaces + unicode (`proj ü x/packages/my app é`), 12.2.3, root cycle; project reached through a symlinked dir, rollback via `--cwd` | pass (2026-12-05; symlink 2026-12-15) | pass (same) | pass (same) |
| Bundled deps (#1618), 12.2.3; `hasShrinkwrap` nested (#753), 10.9.9; dev dep bundle then `npm ci --omit=dev` (e36e3c5), 10.9.11 | patched, both copies (2026-12-07); omit=dev record kept, prune keeps (2026-12-15; v5.2.0 pruned it) | refused loudly exit 1 (2026-11-28); shrinkwrap copy refused, `vex` withholds (2026-12-07) | refused loudly exit 0 (2026-11-28); shrinkwrap copy warned, `vex` wording #2341 (2026-12-07) |
| `install-strategy=linked` / `nested` / `shallow` 12.2.3 (nested/shallow with a transitive patched copy) | pass (linked 2026-11-28; nested, shallow 2026-12-05) | pass (same) | pass (same) |
| Lock layout CRLF / BOM+CRLF / tab; CRLF-shebang bins (#1756) | bins pass 12.2.3 (2026-12-06) | layouts pass 12.2.3 (2026-11-27); bins pass 12.2.3 (2026-12-06) | layouts pass 12.2.3 (2026-11-27); bins pass 12.2.3 (2026-12-06) |
| Unreadable vendor ledger (merge conflict in `state.json`) | n/a | **fail #2275** (open; re-checked 2026-12-11) | n/a |
| `vex -g` inside a project whose own copy is unpatched (10.9.9) | **fail #2502** (open) | n/a | n/a |
| `--vex` on a failed `apply`/`scan` (3f15d74), `--cwd` relative to the doc path, 12.2.3 | pass (2026-12-17; doc removed with `vex_stale_doc_removed`, rewritten on success) | n/a | n/a |
| `--cwd` spellings (abs / relative / `.` / `..`) from an npm 12 workspace member (24b6083) | n/a | n/a | same result for every spelling (2026-12-17; member-dir known non-bug) |
| Mode switching hosted → vendored → agent → hosted → vendored → rollback (12.2.3); vendored → agent → vendored (10.9.9); workspaces (8.19.4 / 12.2.3) | **fail #2304** (open; re-checked 2026-12-14) | pass; hosted → vendored ledger (e736c27) 2026-12-16 | pass (2026-11-28) |
| v3 pins then npm 6.14.18 `npm install` (rewrites a v1 lock) | n/a | pass (2026-12-13; `vex` fails closed `vendor_unwired`, rollback cleans) | pins dropped, known non-bug (`.npmrc` left, rollback exit 1) |
| Patch service failures, 12.2.3: tarball 500 (vendored), `forbidden` grant / view 500 (hosted) | n/a | pass (2026-12-13; exit 1, "1 failed") | pass (2026-12-13; skip named; view 500 pins, `vex` warns and withholds) |
| v3 lock rewritten as v2 after pinning (npm 7.24.2 `npm install`; 12.2.3 `--lockfile-version=2`), then `rollback` | n/a | **fail #2358** (open; re-checked 2026-12-12 on `c93ae85`: rollback leaves the patched mirror integrity). v2 from the start: pass (2026-11-29) | pass 12.2.3 (2026-11-29) |
| Direct git dep (`github:` spec, npm 12 `allow-git=all`) beside a registry dep, 12.2.3 | pass (2026-11-30; git copy skipped) | registry dep pass, git copy refused loudly `vendor_lock_entry_not_rewritable` (2026-11-30) | registry dep pass, git copy warned (2026-11-30) |
| `file:./libs/a` dir dep with a nested dep (12.2.3 v3; 8.19.4 v2; npm 6 consumer) | pass 12.2.3 (2026-11-30) | pass (2026-11-30) | pass (2026-11-30) |
| No lock at all (`.npmrc` `package-lock=false`), 12.2.3 / 8.19.4 | n/a | **fail #2379** (open) | `redirect_npm_no_lockfile`, no hint at the setting (#2379) |
| `npm update` / `npm audit fix` over vendored pins, 12.2.3 | n/a | npm drops the pins (known non-bug); `vex` / `vendor --check` fail closed, a bare re-scan rewires (2026-11-30) | known non-bug |
| npm 12 `allow-remote` from env (`npm_config_allow_remote` / `NPM_CONFIG_ALLOW_REMOTE` none/root) or project `.npmrc` none/root/CRLF over hosted pins | n/a | n/a | pass 12.2.3 (2026-12-01) |
| npm 11.21.3 `npm install --save-exact <dep>` / `npm shrinkwrap` over pins | n/a | pass / known non-bug (2026-12-01; shrinkwrap: `vex_npm_shrinkwrap_only`, rollback refuses with rename hint) | pass / known non-bug (2026-12-03) |
| Git dep (`github:` spec) beside a registry dep on an npm 10.9.9 v3 / 8.19.4 v2 lock | pass 10.9.9 / 8.19.4 (2026-12-06; both copies patched, `vex`, rollback) | pass (2026-12-01; git copy refused `vendor_lock_entry_not_rewritable`) | pass (2026-12-01; git copy warned) |
| v4 `postinstall: socket-patch apply --silent` hook under v5, 12.2.3 | pass (2026-12-01) | pass 12.2.3 (2026-12-06) | pass (2026-12-01) |
| Aliased git dep (`lp: github:left-pad…`) beside registry `left-pad@1.3.0`, 12.2.3 | pass (both copies patched) | pass (git copy refused, `vex` exit 1) | scan pass; standalone `vex` says "No patches … run scan" exit 2 (#2341) |
| Credentials in lock URLs (#2445): token in a git dep `resolved` (npm 10.9.9 / 12.2.3 write it verbatim), userinfo in a registry `resolved` | pass (2026-12-03) | **fail #2676** (open; #2476 closed as its duplicate 2026-12-15) | pass (2026-12-03; rollback restores the registry URL without its userinfo) |
| Patch mirror on npm 7.24.2 / 8.19.4 v2 locks (packages + legacy `dependencies` pinned under the mirror) | n/a | pass 8.19.4 (2026-12-07) | pass (2026-12-06) |
| `dev` / `optional` / `peer` / `devOptional` lock flags kept after rewrite; `npm ci --omit=dev|optional|peer`, 12.2.3 | stale skip on omitted peer / devOptional copy pass (2026-12-10) | pass (dev/optional 12-06; peer `react` under `react-dom`, devOptional, rollback 2026-12-10) | dev/optional pass (2026-12-06); peer pass 12.2.3 (2026-12-13; `--omit=peer` attests from the pin, documented); devOptional pass 12.2.3 (2026-12-14, `--omit=dev`/`optional`/both, rollback) |
| Stale-patch skip, single project: dev copy omitted by `npm ci --omit=dev`/`--only=prod` (v1 / v2 / v3 lock), aliased dev copy, shrinkwrap only, lockfile-only checkout | v2 (8.19.4) / v3 (10.9.9) / alias / shrinkwrap / lockfile-only pass (2026-12-09); **v1 lock fail #2609** (open; v1 never read, stale + prune drops live record; npm 6 and npm 10 `ci` on a v1 lock; v5.2.0 exit 1) | n/a | n/a |
| Prerelease `react@19.0.0-rc-…` (#2539) beside `left-pad` | pass 12.2.3 (2026-12-09) | pass 8.19.4 / 10.9.9 / 12.2.3 (2026-12-09) | pass 12.2.3 as a `peer: true` copy under `react-dom` (2026-12-13) |
| Agent record A + hosted pin B (7d05316), 12.2.3 | n/a | n/a | pass (2026-12-16) |
| Manifest-mode standalone `vendor` (9fae8f4), no blobs, offline, 12.2.3 | n/a | pass (2026-12-11) | n/a |
| BOM root `package.json`, all modes + `vex` + rollback; BOM in bundled copy + bundling parent (19f77cf), 12.2.3 | pass (2026-12-11) | pass; scan totals #2669 (2026-12-11) | pass; scan totals #2669 (2026-12-11) |
| Stale rule (9a95f3b): non-workspace sub-project with only `npm-shrinkwrap.json`; dual lock with a leftover package-lock (12.2.3) | pass (2026-12-11; kept, `package_not_installed`; shrinkwrap wins) | n/a | n/a |
| Project patch: npm 12.2.3 `npm patch` (v4 lock) / `patch-package` file (10.9.9) over a Socket patch | skip `user_patch_conflict` exit 0, consent attests; `vex` remedy loops **#2731** (open, 2026-12-12); scan parity main vs v5.2.0 (2026-12-15) | refused `user_patch_conflict` exit 1, lock untouched; consent wires, `vex_npm_patched_dependency` (2026-12-12) | pass 12.2.3 `npm patch` (2026-12-13; skipped with note, other dep pinned, `vex`, rollback) |
| Paid record kept (b8f8cdf) under a scan without paid access, 12.2.3 | pass | pass (wording #2600 item 6) | pass, wording #2600 item 6 (2026-12-14) |
| `remove` one of two patches; vendored clone under `* text eol=crlf`, 12.2.3 | pass (2026-12-14) | pass (2026-12-14) | pass (2026-12-14) |
| macOS / Windows | probes off (INSTRUCTIONS step 5) | same | same |

## Backlog

1. Re-check open issues when fixed (next re-triage oldest-first: #2275, #2304; #2502 / #2609 re-checked 2026-12-17 on `7b4cb80`, unchanged).
2. Hosted pins under `SOCKET_PATCH_MIRROR_URL` with 5+ patches, then a scan without the mirror (foreign-host withholding; the commit id recorded earlier isn't on main).
3. Common-path cycle on npm 9.9.4 and 6.14.18 (last 12-12/12-13) on the release candidate.
4. `npm audit signatures` over pins (blocked: sandbox can't reach sigstore TUF).
5. Stale-patch skip (#2515): `apply --offline` remedy (#2590 is generic); root `.socket` over two non-workspace sub-projects (10.9.9), untested since #2576 closed.
6. VEX products (#2243): Grype / Trivy `%40scope` match (blocked: no download).
7. `vex -g` + `--product` vs global-only packages after #2502 is fixed.

Mock tip: a ~100-line Python `http.server` mock of the org API (rebuilt 2026-12-17 from `api/types.rs`): POST `patches/batch` (`{components:[{purl}]}`), `by-package`, `view/<uuid>`, `blob/<git-sha256>`, POST `patches/package` granting `{status:granted,url,npmRegistryUrl,artifacts:[{kind:tarball,integrity:{sha512}}]}`; tarball = `npm pack` orig with the marked file, gzip `mtime=0`, served at `/patch/npm/<n>/<v>/tok/<uuid>/`. Pass `--api-url URL --api-token t --org o` (hosted `vex` too, it fetches records) and `--patch-server-url URL` on EVERY hosted command. Agent cells need no mock. The sandbox sets `NPM_CONFIG_USERCONFIG`; override that spelling. Release binary: `npm install @socketsecurity/socket-patch@<ver>`.

## Known non-bugs

Full list: `known-non-bugs/npm.md` (search it with `git grep`). Most likely to be re-filed:
- A bare `scan` after `rollback` re-pins in hosted mode (v5 default for a project with no state).
- npm itself drops a hosted pin on `npm update` / `npm install <pkg>@<same ver>`; `vex` then refuses and a re-scan re-pins.
- Hosted / vendored `rollback` restores the lock but leaves installed patched bytes until the next `npm ci` (documented "reinstall" step).
- Vendored mode refuses a lockfileVersion 1 lock (documented).
- npm 6 with a v1 hosted pin and a cold cache fails EINTEGRITY (documented `redirect_npm_legacy_client`).
- A dir carrying a signed CACHEDIR.TAG is pruned from the crawl (documented).
- Agent mode: `npm ci` reinstalls upstream bytes; `apply` re-patches. Not a bug.
- npm ignores upper-case `.npmrc` keys (`ALLOW-REMOTE=none`), so hosted scan appending `allow-remote=all` beside one is correct.
- `vex` / `list` / `scan` / `apply` from a workspace member dir see nothing when the lock and `.socket/` are at the root (cwd-scoped).
