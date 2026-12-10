[agent] Progress ledger for the scheduled pnpm bug-hunt routine (label pm:pnpm).

Last run: 2026-12-10 (run 64), main `331865b` (adds 611fadc #2606: hosted leaves the pnpm env document / config dependencies on the registry), release v5.2.0, newest pnpm 12.29.0 (`next-12`; `latest` 12.28.0; 11.29.0, 10.34.9, 9.15.9, 8.15.9, 7.33.7 latest per major).

Method (since run 51): agent = real npmjs packages + hand-staged `.socket/` + `apply --offline` (stage only the after blob, so offline rollback of an applied patch needs the before blob too); vendored = local uncommitted test that starts `prebuilt_common::Server::project` and exports `SOCKET_VENDOR_URL` (running the issue-embedded mock is blocked by the sandbox); hosted = `e2e_redirect_pnpm_build pnpm_pinned_matrix` with `SOCKET_PATCH_PNPM_E2E_BIN` (an npm-installed pnpm binary; corepack's pnpm 12 fetches itself from the mock registry and fails), or a local probe test reusing `mount_route_registry` / `mount_route_patch_server`. Vendored lock-off cells (run 58): vendor via the fixture server, copy the committable files, mutate the config, install from an empty store, then `vex --offline -O` (`-o` is `--org`). Earlier method: real pnpm installs on Linux against a local Python stand-in for the patch server and npm registry, modeled on the registry-route legs of `crates/socket-patch-cli/tests/e2e_redirect_pnpm_build.rs` (packages `leaf`, `mid`→`leaf`, `host`, `peer-user` (peer `host`, dep `leaf`); patches A=`leaf` uuid `aaaaaaaa-…`, B=`peer-user` uuid `bbbbbbbb-…`, grants with `npmRegistryUrl`). The script is embedded in #2263. Set `SOCKET_PATCH_SERVER_URL` and `SOCKET_NPM_REGISTRY` to the mock, strip proxy env for pnpm 12, use `--store-dir` per step. Oracle: marker at the top of `index.js` after a fresh-clone `--frozen-lockfile` install from an empty store. Run e2e with `SOCKET_PATCH_PNPM_E2E_VERSION` too, filtered to `pinned_matrix pnpm12`. Release focus: cells last tested before 2026-11-11 count as untested.

## Coverage matrix

One row per workflow; "≤10-18" = last passed by 2026-10-18 on 5.0.x/main of that time, so untested for the release.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common path: scan → fresh frozen install → vex → rollback byte-exact | pass 12.29.0 (12-10); 12.28.0 (12-08), prerelease `react@19.0.0-rc-…` 12.28.0 (12-09); 12.27.0 (12-05); 10.34.9 / 11.29.0 / 12.25.1 workspace (12-03, warm store stays clean); 12.26.0 (12-02); 9.15.9 (11-27) | pass 16 version-agnostic legs + pinned lifecycle 12.29.0 (12-10); pinned matrix + lifecycle / two-document / relocated store 12.28.0 (12-08); digit-led prerelease (#2539 shape) 7.33.7 / 8.15.9 / 9.15.9 / 10.34.9 / 12.28.0 (12-09); pinned matrix 12.27.0 (12-05), incl. `remove` / `add` / `add -D` in-place lock updates with overrides; 10.4.1 / 10.5.1 / 11.0.2 / 12.25.1 (12-03); 12.26.0 (12-02); 9.15.9 / 10.34.9 / 11.29.0 (11-27) | pass pinned matrix + all `pnpm12_*` legs 12.29.0 (12-10), 12.28.0 (12-08), 12.27.0 (12-05); pinned 10.4.1 / 10.5.1 / 11.0.2 / 12.25.1 (12-03); registry route 12.26.0 all `pnpm12_*` legs (12-02); 11.20.0 / 11.29.0 (11-26); trustLockfile path ≤10-18 |
| Registry route: re-lock byte-identical, `update`, `dedupe` keep patch | n/a | n/a | pass 11.20.0 / 11.29.0 / 12.23.0 (11-26) |
| Registry route: `remove` one patch, `repair --offline` after `pnpm remove` | n/a | n/a | pass 11.29.0 / 12.23.0 (11-26) |
| Registry route: `packageManager` with `+sha512.` suffix | n/a | n/a | pass 12.23.0 (11-26) |
| Registry route: scoped package (`@scope/name`, direct + transitive, with and without `@scope:registry=`) | n/a | n/a | pass 11.29.0 / 12.12.1 / 12.27.0: re-lock identical, frozen install patched, vex, byte-exact rollback (12-07); #1619 `tarball:` lock shape not reproduced with a standard tarball path |
| Registry route: pin drops below 11.20 after scan, then re-scan | n/a | n/a | pass 10.34.9 / 11.0.2 (12-07): routed lock still installs; re-scan switches to trustLockfile, frozen install patched, vex |
| Stale patch after a version move (#2515): notice, `scan --prune`, revert | fail #2566: prune drops the record of a still-patched `.pnpm` orphan, re-linked patched on 9.15.9 / 12.0.0 / 12.26.0 / 12.28.0 (10/11 re-import upstream); lock-only evidence pass (12-08) | untested | untested |
| Workspace + `catalog:` (CRLF / LF workspace file) | untested | untested | fallback to trustLockfile, misleading reason: #2264; install + rollback pass 11.29 / 12.23 |
| Vendored with lockfile off (#2441): `.npmrc` / `package-lock=false` / ws `lockfile: false`, override in pkg / ws / both, own `resolutions` / `pnpm.overrides`, `{}` / `null` | n/a | pass 9.15.9 / 10.4.1 / 10.5.0 / 10.5.1 / 10.34.9 / 11.29.0 / 12.26.0: vex attests exactly when pnpm installs the patched bytes (12-04); `packageManager` pin ≠ `.modules.yaml` (10.4.1 / 11.29.0 pins, lock on and off) pass (12-09) | n/a |
| Mixed modes per patch (hosted B + vendored A); git-hosted parent of vendored pkg | untested | hosted/vendored pair refused, pass 12.23.0 (#2263 fixed, 12-01); git parent fail #2391 on 12.23.0 / 12.25.1 (pass 12.22.0); registry tarball-URL parent pass | refusal pass 12.23.0 (12-01) |
| Takeover hosted → vendored | n/a | partial: peer-suffixed refusal (known), then #2263 on 12.23 | — |
| Workspaces / `sharedWorkspaceLockfile: false` / member locks | shared lock, 2 members + transitive copy pass 10.34.9 / 11.29.0 / 12.25.1 (12-03); `--filter` partial installs, re-add after removal, store clean pass 9.15.9 / 10.34.9 / 11.29.0 / 12.27.0 (12-06); member outside root (`../shared`) pass 12.27.0 (12-06) | shared lock pass 12.23.0 (11-27); per-member from root: #2298 (9.15.9 / 10.34.9 `.npmrc` + ws file / 12.23.0, 11-28); member dir refusal pass | unshared member locks pass 12.27.0 / 11.29.0 (route, re-lock identical) / 10.34.9 (trust) (12-06) |
| Global virtual store / custom virtualStoreDir / hoisted | GVS refusal + remedy, hoisted pass 11.29.0 / 12.23.0 (11-27) | hoisted pass 12.23.0 (11-27) | untested (≤10-18) |
| Legacy locks (shrinkwrap.yaml, 5.x, 6.0) on pnpm 2–8 | n/a (agent ignores the lock) | pass pinned matrix 7.33.7 / 8.15.9 (11-28); pnpm 1–6 untested | pass pinned matrix incl. workspace peer instances 7.33.7 / 8.15.9 (11-28); pnpm 1–6 untested |
| Rush / subspaces | untested (≤10-18) | n/a | untested (≤10-18) |
| `patchedDependencies`, aliases, peer-suffixed, injected | patchedDependencies: `user_patch_conflict` refusal, `--allow-patch-conflicts` apply + vex, store clean pass 10.34.9 / 12.23.0 (11-28); `npm:` aliases (alias + direct, alias-only) apply / vex / rollback pass 12.23.0 (11-29); injected (`dependenciesMeta`) apply / check / vex pass 12.23.0 (11-30); peer-suffixed instances (react 17 / 18), also with `virtualStoreDirMaxLength: 40` hashed entry names: both copies patched, store clean, vex, byte-exact rollback pass 10.34.9 / 12.25.1 (12-03); variants reached from different importers: phantom `already_patched` / `already_original` events #2495 (10.34.9 / 12.26.0, also on v5.1.0); `link:` dep with its own `node_modules` pass 12.26.0 (12-04) | injected pass 11.29.0 / 12.23.0, 10.34.9 upstream lock bug (11-30); rest untested (≤10-18) | untested (≤10-18) |
| Build approvals (`allowBuilds`, `onlyBuiltDependencies`) | n/a | pass 10.30.0 / 10.34.9 / 11.5.2 / 11.5.3 / 11.29.0 / 12.23.0: block, quoted, `name@ver` keys, CRLF file, `package.json#pnpm`; flow style gives `vendor_pnpm_build_approval_lost` and its remedy works (11-28); `allowBuilds` 12.26.0 (12-02) | pass 12.27.0 / 11.29.0 (12-05): transitive, member, member-transitive built package; keys `name`, `name@ver`, `name@a || b`; denial; flow / own `overrides` of it / mixed true+false fall back to trust with a reason; BOM / CRLF workspace file. 12.25.1 (12-02, #2420): pins by `packageManager` / `devEngines` / `engines`, `name@ver` key, denial, CRLF + `packages:`, quoted key, comments, 4-space indent; 12.26.0 official legs |
| CRLF-shebang bins (#1756 family) | fail #2352 on 12.x (pnpm 12 keeps CRLF; rollback rewrites / not byte-exact, `apply --check` false fail); pass 9.15.9 / 10.34.9 / 11.0.0 / 11.29.0 apply, vex, byte-exact rollback (11-29) | pass registry pkg 10.34.9 / 11.29.0 / 12.23.0: vendor, re-run, `--check`, vex (source + fresh frozen), bin runs, revert (11-30) | pass transitive + direct bin 10.34.9 / 11.29.0 / 12.27.0: CRLF kept, bin runs, vex, clean rollback (12-06) |
| Config dependency (`pnpm add --config`, #2592 / #2606) | project copy patched, `.pnpm-config` copy left (store), no warning: known non-bug, 12.29.0 (12-10) | n/a | pass 12.29.0 trust + registry route (`engines` pin, probe) and config-only, 12.28.0 route; 11.29.0 `pnpm11_config_*` incl. earlier-release pin + rollback (12-10) |
| `-g` global install | fail #2602 on 11.x / 12.16+ (global virtual store by default; remedy names modes `-g` refuses); pass 10.34.9 / 12.0–12.15, and 12.28.0 with GVS off (12-09) | n/a | n/a |
| macOS / Windows | probes switched off (INSTRUCTIONS.md) | — | — |

## Backlog

1. Re-verify #2264, #2298, #2352, #2391, #2495, #2566, #2602 once a fix lands (none merged as of `331865b`).
2. Registry route on the first pnpm 13 prerelease: 12.28+ warns `namedRegistries` is deprecated ("use `prefix` in `registries`") and that pnpm 13 won't read it.
3. #2566 siblings: hosted / vendored scan after an upgrade that leaves an orphan; stale record in a workspace member with `sharedWorkspaceLockfile: false`.
4. #1619 shape: scoped package whose registry tarball path is non-standard, so pnpm 12.0–12.12 records `tarball:`; hosted scan + rollback.
5. Hosted route with a digit-led prerelease (`react@19.0.0-rc-…`), and a scoped prerelease, on 12.29 (registry route + trustLockfile path).
6. Hosted with `packageManager: pnpm@12.x` (env document holding `packageManagerDependencies`) on the registry route; needs a registry that serves pnpm itself.
7. Pinned matrix for pnpm 1–6 (needs Node 10 / 16) on main.
8. Rush / subspace locks on 12.29, `--frozen-lockfile` / `--offline`.
9. Agent `-g` with several global installs sharing a dep, with GVS off (#435 shape).

## Known non-bugs

Full list: `known-non-bugs/pnpm.md` (search it with `git grep`). Most likely to be re-filed:
- Hosted rollback leaves a `trustLockfile: true` it may have added to a user's own `pnpm-workspace.yaml`, with `pnpm_trust_lockfile_left`.
- pnpm 9.15.9 frozen install in the same checkout after a hosted pin says "Already up to date" and keeps upstream bytes (documented "Reinstall after redirecting").
- `pnpm install --fix-lockfile` / `dedupe` / `--resolution-only` drop trustLockfile-path hosted pins on 11/12 (upstream re-resolution); the registry route keeps them.
- pnpm 12.0.0–12.12.1 record `tarball:` for every scoped-registry package; 12.13+ don't.
- Vendored refuses a user override that references the patched package (`vendor_override_conflict`).
- Mock setup: rollback / vex need `SOCKET_PATCH_SERVER_URL`; pnpm 12 needs proxy env stripped for a localhost registry.
- Peer-suffixed hosted snapshot refused by the hosted → vendored takeover ("not supported yet").
- Agent `apply` skips a package pnpm `patchedDependencies` already patches (`user_patch_conflict`, remedy `--allow-patch-conflicts`).
- Vendored refuses `npm:` aliases, scoped and unscoped (#957, covered by `e2e_vendor_pnpm_build`).
- pnpm 10.34.9 omits `dependenciesMeta` from the lock, so injected-dep frozen installs fail with or without socket-patch (upstream).
