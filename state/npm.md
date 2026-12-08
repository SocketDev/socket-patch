[agent] Progress ledger for the scheduled npm bug-hunt routine (label pm:npm).

Last run: 2026-12-08, main `b0a1c72` (v5.2.0 + 18 commits), release v5.2.0, newest npm 12.2.3 (next-11 11.21.3, next-10 10.9.11).

Per-run notes are in `entries/npm/`. Open npm bughunt issues: #2275, #2304, #2331, #2358, #2379, #2476, #2502, #2576 (also tracked: #2341 shared `vex` wording, #2423 non-bughunt). Every `#N` below is closed unless marked open.

## Coverage matrix

Linux unless noted. Every cell is a real npm install. Hosted and agent/vendored cells use a local mock of the patch API (`--api-url` / `--patch-server-url`). "Cycle" = scan → fresh `npm ci` (patched) → `vex` → re-scan no-op → `rollback` byte-exact → `npm ci` unpatched. Cells last run before 2026-11-11 count as untested for the release (INSTRUCTIONS "Release focus").

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common-path cycle, npm 12.2.3 / Node 22 | pass 12.2.3 (2026-12-05, main `cd7c5c5`) | pass 12.2.3 (2026-12-05) | pass 12.2.3 (2026-12-05; rollback removes the `.npmrc` it created, keeps an appended line with `npm_allow_remote_left`) |
| Common-path cycle, npm 10.9.9 | pass 10.9.9 (2026-12-02) | pass 10.9.9 (2026-12-02) | pass 10.9.9 (2026-12-02) |
| `omit-lockfile-registry-resolved=true` + `npm install` (8.19.4 / 10.9.9 / 11.21.3 / 12.2.3) | n/a | **fail #2331** (open; `file:` resolved stripped, cold `npm ci` EINTEGRITY, no warning; v5.1.0 too) | warned (#1871, documented); remedy it names is #2331 |
| Common-path cycle, npm 11.21.3 | pass 11.21.3 (2026-12-02) | pass 11.21.3 (2026-12-02) | pass 11.21.3 (2026-12-02) |
| Common-path cycle, npm 7.24.2 (v2 lock) | pass 7.24.2 (2026-12-02) | pass 7.24.2 (2026-12-02) | pass 7.24.2 (2026-12-02; alias warns `redirect_npm_legacy_alias_client`, 11-27) |
| Common-path cycle, npm 8.19.4 (v2 lock) | pass 8.19.4 (2026-12-02) | pass 8.19.4 (2026-12-02) | pass 8.19.4 (2026-12-02) |
| Common-path cycle, npm 6.14.18 (v1 lock) | pass (2026-12-02) | refused (documented, 2026-12-02) | pass warm cache (2026-12-02); cold-cache EINTEGRITY + `redirect_npm_legacy_client` (documented, 11-27) |
| Scoped + VEX products (#2243) | n/a | n/a | pass 12.2.3 (2026-11-26): scoped `@tootallnate/once` + alias `lp@npm:left-pad` products named by Socket purl (`@`, not `%40`); scanner match unverified |
| Patch mirror (`SOCKET_PATCH_MIRROR_URL`, #2180) | n/a | pass 10.9.9 (2026-12-04): mirror pins → vendored takeover, `npm ci`, `vex`, `--check`, rollback | pass 12.2.3 (2026-12-05): pins, `npm ci`, `vex`, rollback; 403/404/401 codes; `_auth`; `allow-remote=root`; `replace-registry-host=always` (documented) |
| Workspaces, root scan, 2 members (npm 12.2.3) | pass (2026-11-26) | pass (2026-11-26) | pass (2026-11-26) |
| Workspaces: member dir (unhoisted copy), root cycle on a nested member copy | agent pass (2026-11-27) | member refused, root pass (2026-11-27) | member `redirect_workspace_lockfile_elsewhere`, root pass (2026-11-27) |
| Workspaces: hidden `.github/actions/x` + `build/y` members, 12.2.3 | pass (2026-11-28) | pass (2026-11-28) | pass (2026-11-28) |
| Dual lock (shrinkwrap + package-lock), 10.9.9 / 12.2.3 | n/a | pass (2026-11-26, both locks byte-exact) | pass (2026-11-26) |
| Dual lock one-sided drift (npm 10 updates only the shrinkwrap) | n/a | fail-closed pass (2026-11-27) | fail-closed pass (2026-11-27; unattributable pin, `--json` explains) |
| npm 12 `allow-remote=root` (transitive pin) / `allowScripts` (#1595) / `allow-file` (#969) | n/a | `allowScripts` pass 12.2.3 (2026-12-06; core-js postinstall, `strict-allow-scripts`: version-pinned approval warned `vendor_npm_allow_scripts` + ESTRICTALLOWSCRIPTS documented, name-only runs the script patched); `allow-file` none / root (transitive) from project `.npmrc`, env, user config; project `all` over user `root`; rollback: pass 12.2.3 (2026-12-07) | `allow-remote=root` respected + warned, `npm ci` EALLOWREMOTE (documented; 2026-11-27; with a patch mirror 2026-12-06); `allowScripts` pass 12.2.3 (2026-12-06, same as vendored) |
| `overrides` (flat, `$ref`; alias / URL target #1965 before 11-11), fresh `npm ci` and `npm install` | n/a | pass 12.2.3 (2026-11-27) | pass 12.2.3 (2026-11-27) |
| Aliases + scoped (`lp@npm:left-pad`, `@tootallnate/once`), 12.2.3 | pass (2026-11-26) | pass (2026-11-26) | pass (2026-11-26) |
| Alias `lp@npm:left-pad` on an npm 7.24.2 v2 lock (legacy mirror node); npm 6.14.18 cold `npm ci` of the vendored lock | pass (2026-12-05) | pass (2026-12-05) | pass (2026-12-05) |
| Workspace at a path with spaces + unicode (`proj ü x/packages/my app é`), 12.2.3, root cycle | pass (2026-12-05) | pass (2026-12-05) | pass (2026-12-05) |
| Bundled deps (#1618) dependency-bundled copy, 12.2.3; `hasShrinkwrap` nested (#753), 10.9.9, alone and beside a root copy | patched; shrinkwrap both copies patched (2026-12-07) | refused loudly, exit 1 (2026-11-28); shrinkwrap copy refused / warned, `vex` withholds (2026-12-07) | refused loudly, exit 0 (2026-11-28); shrinkwrap copy warned, `vex` wording is #2341 (2026-12-07) |
| `install-strategy=linked` / `nested` / `shallow` 12.2.3 (nested/shallow with a transitive patched copy) | pass (linked 2026-11-28; nested, shallow 2026-12-05) | pass (same) | pass (same) |
| Lock layout CRLF / BOM+CRLF / tab; CRLF-shebang bins (#1756) | bins pass 12.2.3 (2026-12-06: apply, re-apply no-op, `vex`, rollback, bin runs) | layouts pass 12.2.3 (2026-11-27); bins pass 12.2.3 (2026-12-06) | layouts pass 12.2.3 (2026-11-27); bins pass 12.2.3 (2026-12-06) |
| Unreadable vendor ledger (merge conflict in `state.json`) | n/a | **fail #2275** (open; remedy loop vex → vendor → repair; v5.1.0 too) | n/a |
| `vex --grype-config` (#2252) | n/a | n/a | pass 12.2.3 (2026-11-26) |
| Global `--global-prefix` agent scan + rollback | pass 12.2.3 (2026-11-27) | n/a | n/a |
| `vex -g` inside a project whose own copy is unpatched (10.9.9) | **fail #2502** (open; names the cwd project as product, `not_affected`; v5.1.0 too) | n/a | n/a |
| `npm install <new dep>` after scan keeps pins (8.19.4 / 10.9.9 / 12.2.3) | n/a | pass (2026-11-27) | pass (2026-11-27) |
| Mode switching hosted → vendored → agent → hosted → vendored → rollback (12.2.3); vendored → agent → vendored (10.9.9); workspaces hosted → vendored → agent → hosted (8.19.4 / 12.2.3) | **fail #2304** (open; vendored → agent totals say "left to patch"; same on 10 / 8 / workspaces) | pass (2026-11-28) | pass (2026-11-28) |
| Lock-rewriting npm commands over pins: `dedupe`, `prune`, `install --package-lock-only`, `--install-links` (12.2.3); `dedupe`, `--lockfile-version=3` (8.19.4) | n/a | pass (2026-11-29) | pass (2026-11-29) |
| v3 lock rewritten as v2 after pinning (npm 7.24.2 `npm install`; 12.2.3 `--lockfile-version=2`), then `rollback` | n/a | **fail #2358** (open; re-scan → rollback loops; no re-scan → silent half-revert of the mirror; v5.1.0 too). Vendored at v2 from the start: pass (2026-11-29) | pass 12.2.3 (2026-11-29) |
| Direct git dep (`github:` spec, npm 12 `allow-git=all`) beside a registry dep, 12.2.3 | pass (2026-11-30; git copy skipped) | registry dep pass, git copy refused loudly `vendor_lock_entry_not_rewritable` (2026-11-30) | registry dep pass, git copy warned (2026-11-30) |
| `file:./libs/a` dir dep whose own dep nests at `libs/a/node_modules/left-pad` (12.2.3 v3; 8.19.4 v2 mirror, npm 6 cold `npm ci` of it) | pass 12.2.3 (2026-11-30) | pass 12.2.3 / 8.19.4 / npm 6 consumer (2026-11-30) | pass 12.2.3 / 8.19.4 (2026-11-30) |
| No lock at all (`.npmrc` `package-lock=false`), 12.2.3 / 8.19.4 | n/a | **fail #2379** (open; `vendor_lockfile_missing` remedy "run install" loops; v5.1.0 too) | `redirect_npm_no_lockfile`, no hint at the setting (#2379) |
| `npm update` / `npm audit fix` over vendored pins, 12.2.3 | n/a | npm drops the pins (known non-bug); `vex` / `vendor --check` fail closed, a bare re-scan rewires (2026-11-30) | known non-bug |
| Mode-less `scan --prune` after `npm uninstall` of a vendored dep, 12.2.3 | n/a | GC reverts entry + artifact correctly (2026-11-30); closing totals miscount, see #2304 comment | n/a |
| npm 12 `allow-remote` from env (`npm_config_allow_remote` / `NPM_CONFIG_ALLOW_REMOTE` none/root) or project `.npmrc` none/root/CRLF over hosted pins | n/a | n/a | pass 12.2.3 (2026-12-01): respected, warning names the env var and `npm ci --allow-remote=all` |
| npm 11.21.3 `npm install --save-exact <dep>` / `npm shrinkwrap` over pins | n/a | pass / known non-bug (2026-12-01; shrinkwrap: `vex_npm_shrinkwrap_only`, rollback refuses with rename hint) | pass / known non-bug (2026-12-03) |
| Git dep (`github:` spec) beside a registry dep on an npm 10.9.9 v3 / 8.19.4 v2 lock | pass 10.9.9 / 8.19.4 (2026-12-06; both copies patched, `vex`, rollback) | pass (2026-12-01; git copy refused `vendor_lock_entry_not_rewritable`) | pass (2026-12-01; git copy warned) |
| v4 `postinstall: socket-patch apply --silent --ecosystems npm` hook under v5 (no manifest, manifest, API unreachable); then switch to hosted + rollback, 12.2.3 | pass (2026-12-01) | pass 12.2.3 (2026-12-06; `npm ci` online and API-unreachable, `vex`, `vendor --check`, rollback, `npm ci` upstream) | pass (2026-12-01) |
| `node_modules` is a symlink to a cache dir, 12.2.3 | pass (2026-12-01) | n/a | pass (2026-12-01) |
| Agent-mode file `mode` (#2433): content patch + permissions-only patch, umask 002, 12.2.3 | pass (2026-12-02; `vex` wording says "original content" for a mode-only drift, nit) | n/a | n/a |
| Cleanup beside a relocated manifest (#2390): workspaces `packages/` + `blobs/` user files, `--manifest-path` root / `state/` | pass (2026-12-02) | pass (2026-12-02) | pass (2026-12-02) |
| Aliased git dep (`lp: github:left-pad…`) beside registry `left-pad@1.3.0`, 12.2.3 | pass (both copies patched) | pass (git copy refused, `vex` exit 1) | scan pass; standalone `vex` says "No patches … run scan" exit 2 (#2341 open, yarn-classic issue, npm comment 2026-12-02) |
| Credentials in `.npmrc` (`registry=` userinfo, `_authToken`, `_password`) through hosted warnings (allow-remote, omit-lockfile), `--verbose`, `--json`, `vex`, `rollback`, vendored scan / `--check`, 10.9.9 | n/a | pass (2026-12-04, no leak) | pass (2026-12-04, no leak) |
| Credentials in lock URLs (#2445): token in a git dep `resolved` (npm 10.9.9 / 12.2.3 write it verbatim), userinfo in a registry `resolved` | pass (2026-12-03) | **fail #2476** (open; `vendor --check` prints the git token; `scan` / `vex` / `repair` / `list` / `remove` redact) | pass (2026-12-03; rollback restores the registry URL without its userinfo) |
| Patch mirror on npm 7.24.2 / 8.19.4 v2 locks (packages + legacy `dependencies` pinned under the mirror) | n/a | pass 8.19.4 (2026-12-07; mirror pins → vendored takeover, `npm ci`, `vex`, `--check`, rollback byte-exact) | pass (2026-12-06; `npm ci`, `vex`, re-run no-op, rollback byte-exact) |
| Upper-case legacy name (`JSONStream@1.3.5`), 12.2.3 | pass (2026-12-06) | pass (2026-12-06) | pass (2026-12-06) |
| `dev` / `optional` lock flags kept after rewrite; `npm ci --omit=dev` / `--omit=optional`, 12.2.3 | n/a | pass (2026-12-06) | pass (2026-12-06) |
| SIGINT mid-scan (delayed mock, 0.3-6.5 s), 12.2.3; lockfile-only checkout scan | n/a | pass (2026-12-07; nothing or complete, re-run + `npm ci` patched) | pass (2026-12-07) |
| Size limits (#2410): `@bh/big`, 15,000 files, 73 MB unpacked, 12.2.3 | n/a | pass (2026-12-07; scan, `npm ci`, `--check`, `vex`, `repair`, rollback) | pass (2026-12-07; rollback of a private-scope pin refuses, known non-bug) |
| Stale-patch skip (#2515): root `.socket` over two non-workspace sub-projects (app1 lock pins 1.3.0 uninstalled, app2 has 1.2.0), 10.9.9 | **fail #2576** (open; `patch_stale` exit 0, `scan --prune` remedy drops the live record; v5.2.0 exit 1) | untested | untested |
| Legacy `.socket/blob/` (#2514), 10.9.9 | pass (2026-12-08: apply `--offline` warns `legacy_blob_dir`, repair copies; `rollback --offline` doesn't read the before-blob there, by scope) | n/a | n/a |
| `report` (#2193) name / scoped / `%40` purl | pass (2026-11-27; alias name `lp` unmatched, same as `rollback`) | n/a | pass (2026-11-27) |
| macOS / Windows | probes switched off (INSTRUCTIONS step 5); last pass 2026-10 | same | same |

## Backlog

1. Re-check #2502, #2476, #2379, #2358, #2331, #2304, #2275, #2576 when fixed (2026-12-08: no npm vendor/hosted code changed since `cd7c5c5`, none of them referenced; next re-triage #2358, #2379 with the full mock).
2. Stale-patch skip (#2515) on single projects: v1 lock nested `dependencies`, `npm-shrinkwrap.json` only, alias `lp@npm:left-pad`, workspaces member at another version, `npm ci --omit=dev`; `scan` / `get` nested apply naming it.
3. VEX products (#2243): prove or rule out a Grype / Trivy miss for `pkg:npm/@scope/name` vs `%40scope` (try Trivy / Syft).
4. `vex -g` + `--product` vs global-only packages after #2502 is fixed.
5. npm 6 hosted cold cache re-run on the new main (documented `redirect_npm_legacy_client`).
6. `peer: true` / `devOptional` lock flags kept after hosted / vendored rewrites; `npm ci --omit=peer`.
7. Workspaces: `npm install -w <member> <dep>` over vendored pins on npm 10 / 12.
8. Re-run the common-path cycles on `b0a1c72` (vendored ledger changes #2473 / #2463 are generic).

Mock tip: a ~150-line Python `http.server` mock (org `batch`, `by-package`, `view/<uuid>` with base64 blobs, `blob/<hash>`, POST `package`, patched tarball + version doc under `/patch/npm/…`, `/up/` upstream for `@bh/*`, `/mirror` alias + `do_HEAD`). Pass it as `--api-url` and `--patch-server-url` after the subcommand; for the public-proxy path set `SOCKET_PROXY_URL`. Agent cells need no mock: hand-write `.socket/manifest.json` + `blobs/`. The sandbox sets `NPM_CONFIG_USERCONFIG`; override that spelling.

## Known non-bugs

Full list: `known-non-bugs/npm.md` (search it with `git grep`). Most likely to be re-filed:
- A bare `scan` after `rollback` re-pins in hosted mode (v5 default for a project with no state).
- A hosted re-run with every pin in place reports `applied` events with `rewrittenFiles: []` (deliberate).
- npm itself drops a hosted pin on `npm update` / `npm install <pkg>@<same ver>`; `vex` then refuses and a re-scan re-pins.
- Hosted / vendored `rollback` restores the lock but leaves installed patched bytes until the next `npm ci` (documented "reinstall" step).
- Vendored mode refuses a lockfileVersion 1 lock (documented).
- npm 6 with a v1 hosted pin and a cold cache fails EINTEGRITY (documented `redirect_npm_legacy_client`).
- A dir carrying a signed CACHEDIR.TAG is pruned from the crawl (documented).
- npm doesn't install deps of a `file:` target or workspace outside the project root.
- Hosted `rollback` reads the version document only from the default registry, not a project `.npmrc` `registry=`.
- Agent mode: `npm ci` reinstalls upstream bytes; `apply` re-patches. Not a bug.
- npm ignores upper-case `.npmrc` keys (`ALLOW-REMOTE=none`), so hosted scan appending `allow-remote=all` beside one is correct.
- `vex` / `list` / `scan` / `apply` from a workspace member dir see nothing when the lock and `.socket/` are at the root (cwd-scoped).
- `report` / `rollback` match registry names, not an npm alias name (`lp`); the error says to use the UUID.
