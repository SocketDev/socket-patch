[agent] Progress ledger for the scheduled Bun bug-hunt routine (label pm:bun).

Last run: 2026-12-19 (run 72), main `585a105`, latest release v5.2.0, newest Bun 1.5.0 (released 2026-12-18; canary 20261218.1 not compared).

## Method (Linux sandbox)

- `unset BUN_OPTIONS` (the sandbox exports `--smol`). Bun binaries: `npm i --no-save --ignore-scripts @oven/bun-linux-x64@<v>` in a scratch dir. On Bun ≥ 1.2, `bunfig [install] saveTextLockfile = false` writes `bun.lockb`; Bun 1.1.x writes `bun.lockb` only.
- Full Python patch-API mock (if needed): npm registry (packument, `/<name>/<ver>`, tarball) + `POST /v0/orgs/o/patches/batch`, `GET …/by-package/<purl>`, `POST …/package` (`{"results":{uuid:{"status":"granted","url","purl","artifacts":[{"kind":"tarball","url","integrity":{"sha512"}}]}}}`), `GET …/view/<uuid>` (`blobContent`), `/patch/npm/<name>/<ver>/<tok>/<uuid>/<leaf>.tgz`. Env: `SOCKET_API_URL` / `SOCKET_API_TOKEN=fake` / `SOCKET_ORG_SLUG=o`, `SOCKET_PATCH_SERVER_URL` / `SOCKET_PROXY_URL` / `SOCKET_VENDOR_URL` / `SOCKET_NPM_REGISTRY` = mock. npmjs: `NODE_EXTRA_CA_CERTS=/root/.ccr/ca-bundle.crt`. `vex` needs a root `version`.
- The repo's real-Bun e2e suites run with `PATH=<bun dir>:$PATH SOCKET_PATCH_BUN_E2E_REQUIRED=1 SOCKET_PATCH_BUN_E2E_VERSION=<v> SOCKET_PATCH_BUN_LOCKB_REQUIRED=1 cargo test --release -p socket-patch-cli --test …`. `<v>` must equal `bun --version` (a canary prints the next version). Quote every path in cell scripts.
- Patch mirror: 2nd port serving `/artifactory/socket-patch` tarball paths (HEAD + GET); `--patch-mirror-url`.
- Oracle: a fresh-checkout `bun install --frozen-lockfile` with an empty `BUN_INSTALL_CACHE_DIR`, then the marker bytes in `node_modules`, the mock's request log (which host served the tarball), byte compares of the lock, and `vex -O`. Test repos need `node_modules/` in `.gitignore`.
- A made-up package's registry must serve the packument, `/<name>/<version>` and the tarball; keep one mock process per cell (a restart changes tarball integrity). Agent-only cells: hand-write the manifest + blob, `apply --offline`. Fastest hosted mock: copy `tests/mode_migration_bun.rs` to a scratch test (`uuid_v` record vs `uuid_h` pin; its batch mock over-answers, mount only the queried deps; build with `--test <name>`, never `--tests`); swap `target/release/socket-patch` for a release binary (npm `@socketsecurity/socket-patch-linux-x64-gnu`) and rerun the test exe to compare.

## Coverage matrix

Also pass (12-06 … 12-09, 1.4.5): symlinked project dir + `bun ci`; SIGKILLed scans converge; `packages/.tools` project (#1631).

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Repo real-Bun e2e suites (redirect, vendor, lockb, mode migration, takeover, eject: 102 tests) | pass 1.5.0 102/102 (`585a105`, 2026-12-19); 1.4.5 102/102 (12-18); canary 20261213.1 (prints 1.5.0) (`c93ae85`, 2026-12-14); 1.1.39 (2026-12-04); 1.2.23 / 1.3.9 / 1.3.10 (2026-11-27) | | |
| Common path, single project, `bun.lock` v0/v1/v2 (scan → frozen fresh install → `vex` → unwind → install) | pass 1.5.0 v2 single + isolated ws + lockb: frozen cold clone, `vex`, rollback (`585a105`, 12-19); 1.4.5 v2 (12-11); canary ws hoisted + isolated + alias (2026-12-13); 1.2.23–1.3.10 v1 (12-05); 1.1.39 v0 (12-03); space + `ü` path (12-06) | pass 1.4.5 (`19f77cf`, 2026-12-11); others same | pass 1.4.5 (`b0a1c72`, 2026-12-08); others same; credentialed bunfig registry (12-03) |
| `.npmrc` vs `bunfig.toml` registry conflict (Bun ≤ 1.3 takes `.npmrc`, ≥ 1.4 bunfig; 1.5.0 same as 1.4, 12-19) | n/a | v1: vendored takeover refuses the restore (documented), see #2540 comment (2026-12-12) | v2 1.4.5 pass; v1 1.3.9: unwinds refuse with a no-op remedy on a committed pin: #2540 (2026-12-12) |
| Common path, single project, `bun.lockb` (1.1.39 → 1.4.5) | pass 1.4.5 (`19f77cf`, 2026-12-11); 1.1.39 ws (2026-12-08); 1.2.23 / 1.3.9 / 1.3.10 (2026-12-05); canary, space + `ü` path (2026-12-06) | pass 1.4.5 (`19f77cf`, 2026-12-11) | pass 1.4.5 frozen clone + `vex` (2026-12-08); rollback remedy no-op on a committed pin: fail #2540 |
| Workspaces (text v0/v1/v2 + lockb, hoisted + isolated) | pass 1.1.39 lockb / 1.2.23 / 1.3.9 / 1.3.10 / 1.4.5 / canary text + lockb, frozen + `apply` + `vex`, rollback byte-exact (`cd7c5c5`, 2026-12-05); npm alias isolated (2026-12-01) | pass same versions, `vendor --revert` byte-exact (2026-12-05); aliases, member-nested copy (2026-11-30); text v0/v1 refused (documented) | pass same versions (2026-12-05); text rollback byte-exact; v0 refused (documented); catalogs, `!` negation, dot-dir members (2026-11-28) |
| Takeovers (agent → hosted, hosted ⇄ vendored, partial #1039, superseding uuid) | agent → hosted → vendored → hosted → agent chain pass 1.4.5 text + lockb, single + ws (2026-12-05) | hosted → vendored, partial, superseding uuid pass text + lockb 1.4.5 (2026-11-27 … 12-02) | vendored → hosted (`redirect_takeover_reverted_vendored`), with mirror, superseding uuid pass text + lockb 1.4.5 (2026-11-27 … 12-02) |
| Unwinds (rollback / remove / `vendor --revert` / `scan --prune` / `repair`) | offline rollback hoisted + isolated (3 `.bun` copies) restores bytes, re-apply, `repair` pass 1.4.5 (`47afb28`, 2026-12-15); `remove <purl>` text + lockb ws (2026-11-27) | `vendor --revert` byte-exact, `repair`, `vendor --check` pass (2026-11-27). After `bun update` / `bun add pkg@newer`: lockb + default registry pass; text lock with a `bunfig.toml` registry: every unwind drift-keeps, fail #2647 (1.2.23 / 1.4.5, 2026-12-10) | rollback pass text (all versions); `scan --prune` n/a; vendored `--prune` after `bun remove` pass (1.4.5, 2026-11-28) |
| `vex` (isolated linker, lockfile-only, workspaces) | pass all common-path cells (2026-11-27) | pass all common-path cells (2026-11-27) | pass all common-path cells + mirror ws (2026-11-27); refuses on an unreinstalled live tree with a clear message |
| sha512 boundary (1.3.9 digest-less 2-tuple heal vs 1.3.10) | n/a | pass 1.3.9 `bun add` drop → re-run re-pins on disk (2026-11-27) | pass 1.3.9 heal on a mirror URL, install from mirror (2026-11-27) |
| `--frozen-lockfile` / `bun ci` / `--filter` after rewiring | n/a | pass 1.4.5 text + lockb ws with an npm alias (2026-11-29) | pass 1.4.4 single + mirror (2026-11-26); 1.4.5 ws alias (2026-11-29) |
| Patch mirror (experimental, #2180): fresh pin | n/a | n/a | pass 1.4.5 text v2 + lockb, single + ws hoisted/isolated, 1.3.10 text v1 ws; HEAD 404/401/403/302/500 handled (2026-11-29) |
| Mirror: re-run / superseding uuid | n/a | n/a | text v2 pass (2026-11-30). lockb: fail #2384 |
| Patch mirror: project already pinned on the patch server | n/a | n/a | pass `redirect_mirror_pin_not_moved`, remedies work (2026-12-01). Reverse case: text pass; lockb fail #2384 (was #2406) |
| npm-style `bin` CRLF shebang rewrite (#1756, Bun does it too) | pass hoisted + isolated: apply, bin runs, `vex`, rollback keeps LF (1.4.4, 2026-11-26) | pass hoisted + isolated, `vex`, revert (1.4.5, 2026-11-29) | pass hoisted + isolated, `vex`, rollback via `BUN_CONFIG_REGISTRY` (1.4.5, 2026-11-29) |
| `globalStore` (Bun ≥ 1.3.14) | refuses with a working remedy, shared cache untouched (1.4.5, `47afb28`, 2026-12-15) | pass, private cache link (1.4.5, 2026-11-28) | pass, shared registry entry untouched (1.4.5, 2026-11-28) |
| Global `-g` | pass scan / bin / `vex -g` / `rollback -g` (1.4.5, 2026-11-29) | n/a | refuses `--global` with hosted (documented, 2026-11-29) |
| `bun patch` interplay (#367 / #1019) | n/a | URL-keyed user patch skipped on takeover, rollback warns dropped (1.4.5, 2026-11-28); aliased `bun patch lp` skipped / refused with `--allow-patch-conflicts` (1.4.5, 2026-11-30) | URL-keyed survives superseding; registry-keyed lockb skipped (1.4.5, 2026-11-28); aliased `bun patch lp` skipped (1.4.5, 2026-11-30); text v2 key + agent record of a replaced patch: skipped, record kept, exit 0 (`7b4cb80`, 12-17) |
| Lifecycle scripts / `trustedDependencies` / default trust | n/a | default-trust refusal incl. alias pass; alias trusted by real name: fail #2335 (2026-12-02) | same: skip pass, alias trust fail #2335 (2026-11-28) |
| `.gitignore` / LFS on vendored artifacts | n/a | `*.tgz` rule: still committed; `.socket/` / `vendor/` rules: clear refusal (2026-11-28). `git lfs track '*.tgz'` clone installs frozen (2026-12-05); legacy `* -text` + LFS pointer: `repair` heals (2026-12-06) | n/a |
| `file:` folder copy of the patched version in a member (text + lockb ws) | pass: both copies patched, `vex` attests (1.4.5, 2026-12-05) | registry copy wired, folder copy unpatched, no scan warning, `vex` omits it (known non-bug) (2026-12-05) | `redirect_unattributable` veto (known non-bug) (2026-12-05) |
| Vendored dry run / `--max-new-patches` on a URL-tarball dep (text + lockb) | n/a | fail #2554 (was #2479) (1.4.5, 2026-12-03) | pass: warns `redirect_bun_non_registry_entry_skipped`, URL credential never printed (1.4.5, 2026-12-03) |
| Prerelease / `+build` versions (`1.3.1-0`, `19.0.0-rc-…`, `1.0.0+build.5`), text + lockb; `1.3.1-0` via npm alias in a ws member, hoisted + isolated | pass 1.4.5 (`331865b`, 2026-12-10) | pass 1.4.5, revert byte-exact (2026-12-10) | pass 1.4.5, rollback byte-exact (2026-12-10) |
| BOM / CRLF `bun.lock` (Bun accepts both) | n/a | pass 1.4.5, BOM kept, revert byte-exact (2026-12-09) | pass same, rollback byte-exact (2026-12-09) |
| CRLF / BOM / CRLF+BOM `package.json` + `bunfig.toml` (single + ws hoisted/isolated, text + lockb) | pass 1.4.5: scan, frozen clone install patched, `vex`, manifests untouched, rollback (2026-12-07); BOM + `overrides` → `vex` attests (#2636, `19f77cf`, 2026-12-11) | pass same, `vendor --revert` byte-exact text + lockb (2026-12-07) | pass same, text rollback byte-exact (2026-12-07) |
| `--json` scan / re-run / rollback | n/a | n/a | pass 1.4.5 text + lockb; re-run `applied` with `pinChanged:false` (documented), lockb rollback `hosted_restore_refused` (#2540) (2026-12-07) |
| Stale patch (#2515; text + lockb, single + ws, npm alias) | pass 1.4.5 hoisted + isolated: warning, `scan --prune` drops record + blob (`47afb28`, 2026-12-15); 1.1.39 lockb ws, alias, legacy `.socket/blob/` (2026-12-08) | pass 1.4.5 lockb: warning, `scan --prune` reverts, clone patched (2026-12-08) | pass 1.4.5 text: names the agent record stale; mode-less `scan --prune` runs agent GC (2026-12-08) |
| Stale record vs a lock below `--cwd` (#2632): sibling Bun projects, nested ws, stray member lock; nested lock-only (no `node_modules`) incl. npm alias, third version pruned | pass 1.4.5 text + lockb (`47afb28`, 2026-12-15); 1.1.39 lockb + v0 text (`19f77cf`, 2026-12-11) | n/a | n/a |
| Vendored record with no `.socket/blobs` (#2595), text + lockb | n/a | pass 1.4.5: frozen clone patched, `apply --offline` exit 0, `vex`, `--revert` byte-exact (`19f77cf`, 2026-12-11) | n/a |
| Agent record A superseded by hosted B (#2588), text + lockb | pass 1.4.5: frozen clone holds B, `apply` exit 0 `patch_superseded`, `vex` attests B (`331865b`, 2026-12-10) | n/a | lockb rollback refusal = #2540 |
| Paid record, rescan without paid access (#2600), text + lockb | pass 1.4.5: record + lock untouched, still patched (2026-12-10) | pass same | pass same |
| Patched pkg is a devDependency, `bun install --production` (frozen and not) | pass canary 20261212.1: `apply` skips `package_not_installed` exit 0, `vex` omits it (2026-12-13) | pass 1.4.5 text + lockb single, text ws; 1.1.39 lockb, 1.3.9 text: prod install omits it, lock unchanged, full frozen install patched, `vex` attests from the wiring (2026-12-14) | pass 1.4.5 text + lockb single + ws; 1.1.39 lockb, 1.3.9 text ws: same (2026-12-14) |
| Agent → hosted superseded-record drop (#2620) | nested independent project: fail #2902 (`fe433b0`, 12-16). URL-tarball alias copy of the same release, text + lockb: record kept, fresh hook patches it (1.4.5, `585a105`, 12-18) | n/a | n/a |
| Text `bun.lock` v3 (nested `overrides` / path `resolutions` on the patched pkg), single + ws hoisted/isolated | n/a | pass 1.4.5: frozen clone patched (all copies), `vex`, `--revert` byte-exact, frozen after (`585a105`, 12-18) | pass same, rollback byte-exact (12-18) |
| macOS / Windows | untested on main: probe workflows are off, Linux only | | |

## Backlog

1. #2902: re-test when fixed (nested independent project, text + lockb; also sibling `*/*` projects and a ws root with a nested non-member). Next for #2620: an isolated-linker workspace and `get --mode hosted --dry-run` wording (`bun patch` copy 12-17 and URL alias copy 12-18 pass).
2. #2540: re-test when fixed (committed hosted `bun.lockb` pin, rollback + `remove`; the new remedy must work when followed literally). Also the text v0/v1 `.npmrc` ≠ bunfig registry shape (comment 2026-12-12).
3. #2554: re-test the Bun part when fixed (dry run `[would-refuse]`, rollout skips the refused purl; text + lockb).
4. #2384: re-test when fixed (lockb reverse case; lockb re-run with the mirror at 200 / 401 / 5xx sends no HEAD).
5. #2335: re-test when fixed (alias trusted by real name and by alias name, hosted + vendored).
6. Each new main SHA: repo real-Bun e2e suites, then vendored + hosted common path + `vendor --revert` byte-exact with the full mock (last full run `19f77cf`; #2803 / #2809 refactors not yet covered end to end). #2901 stale-VEX removal is generic; low priority on Bun. Patch mirror outside the suites not re-run since v5.2.0.
7. #2647: re-test when fixed (text v1 + v2, custom registry and `bunfig.toml` naming npmjs; `bun update`, `bun add pkg@newer`; same-version fork tarball must stay drift).
8. Each new Bun release or canary: compare its text and lockb bytes with the latest stable, run the repo e2e suites. 1.5.0 (12-19): lock bytes = 1.4.5, same layout. Still to do: full-mock hosted + vendored common path, `globalStore` refusal.
9. macOS / Windows (path quoting, junctions, `bun.cmd`): can't be probed now. Note likely platform differences in issues.

## Known non-bugs

Full list: `known-non-bugs/bun.md`. Search it with `git grep -n <term> origin/bughunt/ledger -- known-non-bugs/bun.md`. The ones most likely to be re-filed:

- Hosted `bun.lockb` pins: `rollback` / `remove` refuse with the `git checkout -- bun.lockb` remedy (documented). `bun.lockb` takeovers are semantically identical, not byte-exact.
- Documented refusals (docs/testing/bun-compatibility.md): a version-0 workspace lock in hosted mode (`redirect_bun_workspace_unsupported`), a pre-v2 workspace lock in vendored mode (`vendor_bun_workspace_unsupported`).
- A hosted run on a user `file:` / URL tarball of the patched `name@version` warns `redirect_bun_non_registry_entry_skipped` and doesn't attest it (#497 design). Only the patch-server-pin case under a mirror is a bug (#2279).
- With pins on the mirror, `vex` / `rollback` run without `SOCKET_PATCH_MIRROR_URL` see no hosted pins (documented).
- Commands run from a workspace member see no manifest (`.socket/` is at the root); `scan` there refuses `redirect_workspace_lockfile_elsewhere`.
- A mode-less `scan` is hosted by default on a Bun project and re-pins, so use `--mode agent` for agent cells.
