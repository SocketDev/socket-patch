[agent] Progress ledger for the scheduled Yarn Berry (2+) bug-hunt routine (label pm:yarn-berry).

Last run: 2026-12-15 (run 58), main `47afb28` (43 commits past `c93ae85`: #2627 reference `npmPackageJson`, #2660 undo via the project registry, lock-index refactors), release v5.2.0, newest yarn 4.19.0.

Compacted in run 49: the per-run matrix rows and the known-non-bug list (runs 1-48) moved out; the old version is in this branch's history (commit before run 49). Open `pm:yarn-berry` issues: #2369 (mirror warnings, filed run 50; no fix as of `47afb28`), #2415 (`pinChanged` false on a newly added descriptor, filed run 51; still reproduces on `47afb28`, run 58). Mock note (run 54): strip the query string (`?capabilities=file-modes`) before routing POSTs, add a reference `status` override to test withdrawn pins, and run the mock with Bash `run_in_background` (a `&` child dies with the shell). `vex` takes `-O` for the output file (`-o` is `--org`).

Mock for #2627: add `npmPackageJson` (the tarball's package.json text) to the reference result; serve `/patches/blob/<hash>` by hash (orig vs patched) or agent rollback fails `missing_blob`. Kill points for a commit: `strace -f -e trace=rename -e inject=rename:delay_enter=1500000` and kill -9 when the Nth `rename(` line shows (per-thread `when=N` counters don't work with tokio). Harness (rebuild each run, ~10 min): yarn via `corepack yarn@X` with `NODE_USE_ENV_PROXY=1 COREPACK_NPM_REGISTRY=https://registry.npmjs.org` (repo.yarnpkg.com is unreachable). A Python mock serves the patch API (`/v0/orgs/<org>/patches/{batch,by-package,package,view,blob}`), the tarball, `/upstream/npm/<uuid>.json` (needed by hosted rollback) and any `<base>/patch/...` path as a mirror. Pass `--patch-server-url <mock>` to every command (and `--api-url <mock> --org test-org --api-token fake` to `vendor` and agent `rollback`, or they go to the blocked public proxy), or rollback/remove/list don't see the pin. Put the mirror on a different port from the patch server: the patch-server origin owns its whole host. The checksum comes from a bootstrap `file:./patched.tgz` install. The mock must answer HEAD on the mirror and serve scoped purls as `pkg:npm/@scope/…`. Set `YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1`. `patches-api.socket.dev` is blocked (403). Vendored: `vendor` is service-only now (a hand-staged `.socket/` + `--offline` fails `vendor_service_offline_conflict`), so pin hosted first and run `vendor --patch-server-url <mock>`; it downloads the hosted tarball. `mode_migration_npm` berry legs can't run here (their reqwest client rejects the proxy CA).

## Coverage matrix

Linux only (macOS/Windows probes are off). Versions are yarn releases; date is the last pass. Linker node-modules unless noted.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common path: scan, fresh `--immutable --check-cache`, vex, rollback byte-exact | pass 4.19.0 + workspace/alias 3.8.7 pnpm and node-modules + 2.4.2 (2026-12-15, `47afb28`); 4.0.2 workspace, dep with `dependencies`+`bin` (2026-12-05); v5.2.0: 4.19.0 + 3.8.7 pnpm-linker workspace (2026-12-03); 2.4.2 (2026-11-27) | pass 4.19.0 (2026-12-15, `47afb28`); 4.0.2 by hand + 4.19.0, workspace, dep with `dependencies`+`bin` (2026-12-05) | pass 4.19.0 via reference `npmPackageJson` and via download, byte-identical to v5.2.0; pnpm-linker workspace; two Berry projects below a git root (2026-12-15, `47afb28`); workspace, two ranges, `dependencies`+`bin` kept (2026-12-05); 4.0.2 (2026-12-01) |
| Patch mirror (`SOCKET_PATCH_MIRROR_URL`, new since v5.1.0) | n/a | mirrored hosted pin → `vendor` takeover + `--revert` byte-exact: pass 4.19.0 (2026-11-27) | pass 4.19.0, 4.0.2: workspace `get <uuid>` from member (refused, names root) and root (pin, rollback byte-exact) 4.19.0 (2026-12-07); pin, fresh install, re-scan no-op, rollback byte-exact, `catalog:` + named catalog workspace, trailing-slash and host-case base, 404/down mirror → `redirect_mirror_unavailable` nothing written, earlier patch-server pin → `redirect_mirror_pin_not_moved` and its remedy works (but two false warnings beside it: fail #2369, 2026-11-29), pin on another base → `redirect_pin_on_unconfigured_host` (2026-11-27); `repair` (`redirect_only_project`) and `scan --mode hosted --prune` (`redirect_prune_ignored`) leave the mirror pin byte-identical (2026-12-01) |
| Yarn 2/3 (cacheKey 7/8) | pass apply + rollback 2.4.2, 3.8.7 (2026-11-27) | refused by design (2026-11-27) | refused by design (2026-11-27) |
| PnP refusal (`.pnp.cjs`, `${}` linker, `.env.yarn`) | real 4.19.0 `"${LINKER:-pnp}"` + `.env.yarn`: node-modules patches, pnp refused (2026-12-07); e2e safety suite 26/26 (2026-11-29) | same (2026-12-07) | same (2026-12-07); real PnP 4.19.0 refused `yarn_pnp_unsupported` (2026-11-29) |
| Workspaces, `catalog:`, member adds, aliases | pass 4.0.2/4.18.1 (runs 38-48, untested since 2026-11-11) | e2e workspaces CRLF 4.19.0 (2026-11-29) | pass 4.19.0: catalog (2026-11-27); 3 ranges on one entry + `enableImmutableInstalls` + `workspaces focus` (2026-11-29) |
| Renamed copies (`portal:`/`link:`/`file:`/`exec:`/`github:`) | n/a | `github:`+`exec:`: wired, copies skipped with reason, vex omits: pass 4.19.0 (2026-12-07) | all five: `redirect_copy_unpatched` per copy, vex fails closed, rollback byte-exact: pass 4.19.0 (2026-12-07) |
| Custom registry / `npmScopes` / env registry rollback | n/a | custom `npmRegistryServer`: takeover, lock churn, `--revert` → immutable install pass 4.19.0 (2026-12-05) | custom `npmRegistryServer` pin, cold install, rollback byte-exact 4.19.0 (2026-12-05); scoped pkg + `npmScopes` token + `npmAlwaysAuth`: no auth to patch host 4.19.0 (2026-11-29) |
| compressionLevel, CRLF / mixed EOL, BOM, zero-install cache | CRLF: e2e 4.19.0 (2026-11-29) | CRLF e2e 4.19.0 (2026-11-29); BOM `.yarnrc.yml` + `mixed` refused (2026-12-03) | compressionLevel quoted/`${}`/comment pass, `mixed`/`9` refused, 4.19.0; CRLF e2e (2026-11-29); BOM `.yarnrc.yml` pin/install/rollback pass (2026-12-03) |
| Takeovers (hosted↔vendored), interrupts (SIGKILL), journals | n/a | hosted→vendored + `--revert` byte-exact, 4.19.0 (2026-11-29); SIGKILL during `vendor` before/between commit renames (strace) → journal replay, also after a user `yarn install`: pass 4.19.0 (2026-12-05); SIGKILL during the hosted→vendored takeover before the package.json/yarn.lock/state.json rename → `vendor_commit_recovered`, immutable install, `--revert` byte-exact: pass 4.19.0 (2026-12-15) | vendored→hosted + rollback byte-exact, 4.19.0 (2026-11-29); SIGKILL between hosted's package.json and yarn.lock renames: re-scan completes it, rollback refuses with a working remedy, plain `yarn install` also completes it: pass 4.19.0 (2026-12-07) |
| Unreadable vendor ledger (#2250) | n/a | rollback/remove/`--revert`/`--check` report `vendor_state_unreadable`, nothing written: pass 4.19.0 (2026-11-27) | n/a |
| Stray `MODULE.bazel` (empty, or rules_js dep without a translate) | n/a | unaffected: pass 4.19.0 (2026-11-27) | same |
| Repo berry e2e suites (redirect, vendor, pnpm linker, workspaces, PnP safety) | 74/74 pass 4.19.0 LF + 48/48 CRLF (2026-12-15, `47afb28`; the 2.4.3 legacy legs can't fetch yarn here) | same | same |
| Credential redaction in yarn.lock quotes (#2445, v5.2.0) | n/a | `https://u:tok@…?auth_token=` descriptor redacted in the vendored error: pass 4.19.0 (2026-12-03) | redacted in `unsupported_protocol` warning: pass 4.19.0 (2026-12-03) |
| Zero-install `.yarn/cache` + `yarn install --immutable --immutable-cache` | n/a | YN0056 after the pin, no warning: known docs gap (re-confirmed 4.19.0, 2026-11-27) | same |
| Lock churn after pin (`yarn add`/`yarn up`) → rollback | n/a | root `yarn add` + range change, and member `workspace add`, then `--revert`: pass 4.19.0 (2026-12-05) | pass 4.19.0 (2026-11-29); workspace rollback byte-exact 4.19.0 (2026-12-01) |
| `details.pinChanged` (new since v5.1.0, #2307) | n/a | n/a | pnpm linker true/false (2026-12-03); fresh pin true, re-run false, sibling added later false/true, UUID update true, `get <uuid>`, dry run, workspace, mirror: pass 4.19.0 + 4.0.2 (2026-12-01); member adds a new range onto a pin → false: fail #2415 |
| Withdrawn pin sweep (reference `withdrawn`) | n/a | not swept (hosted-only by contract), stays `already_vendored`/`not_affected` 4.19.0 (2026-12-15) | pass 4.19.0: `rolledBack` `patch_withdrawn`, byte-exact, registry bytes installed (2026-12-07); workspace, two ranges on one entry (2026-12-13) |
| SIGKILL mid hosted `rollback` | n/a | n/a | orphaned lock pin, documented non-bug (re-confirmed 4.19.0, 2026-12-13) |
| `report`, `vex --grype-config` | n/a | untested | pass 4.19.0 (2026-11-29) |
| Vendored digit-led prerelease (#2567) | n/a | `react@19.0.0-rc-66855b96-20241106`: vendor, immutable fresh install, `vendor --check`, vex matrix, `--revert`: pass 4.19.0 (2026-12-09) | hosted pin, immutable `--check-cache`, require, vex, re-scan `pinChanged: false`, rollback byte-exact: pass 4.19.0 (2026-12-13) |
| Stale verdict vs lockfiles below `--cwd` (#2632) | `scan --mode agent --prune` keeps the record (2026-12-13); root manifest, berry lock-only project below at the recorded version (LF, CRLF, berry workspace + `npm:` alias, BOM root) → kept `package_not_installed`; member leftover lock ignored; PnP project below not counted: pass 4.19.0 (2026-12-11) | n/a | n/a |
| Vendored project without committed `.socket/blobs/` (#2595) | n/a | fresh checkout `--immutable --check-cache` + `apply --offline` exit 0 "1 vendored": pass 4.19.0 (2026-12-11) | n/a |
| Agent stale-patch skip (#2515), aliases, nested member copies | `patch_stale` skip exit 0, `--check`/scan name it, `scan --prune` removes it; `npm:` alias and member-nested copies patched: pass 4.19.0 (2026-12-09) | n/a | n/a |
| Agent pnpm linker + custom `pnpmStoreFolder` | pass 4.19.0 workspace, store path with a space, rollback byte-exact (2026-12-09) | n/a | n/a |
| Paid pin vs no paid access (#2600), superseded agent record (#2588) | #2588: agent free record + hosted paid pin → `apply`/`--check`/vex `patch_superseded`: pass 4.19.0 (2026-12-13) | n/a | #2600: re-scan without paid access keeps the lock byte-identical (`forbidden` skip), vex fails closed, rollback byte-exact: pass 4.19.0 (2026-12-13) |
| Reference `npmPackageJson` (#2627): `bin`, implicit `node-gyp` | n/a | n/a | pass 4.19.0: no download, lock identical to the download path and v5.2.0; `bufferutil` drops `node-gyp` the same way (rollback: #2653 family) (2026-12-15) |
| Global `-g` | pass 4.12.0 (pre-v5) | n/a | refused |

## Backlog

1. Re-check #2369 and #2415 when fixes land (if #2415's fix reworks attribution, also check `pinChanged` after a re-scan completes a SIGKILL-halved pin: it reports `null`, run 54).
2. Withdrawn paid pin while a free patch is still granted: with a mock that drops the withdrawn patch from batch/by-package, does one scan move to the free patch or only roll back?
3. Reference `npmPackageJson` edge shapes with real yarn: scoped package with a string `bin`, BOM text, `optionalDependencies`/`peerDependencies` and `os`/`cpu` conditions (compare with the download path).
4. Withdrawn sweep on the mirror.
5. #2660 with real yarn: custom `npmRegistryServer` mirror, rollback when only that registry serves the version document.
6. Re-run the repo berry e2e suites on the next yarn release (`SOCKET_PATCH_YARN_BERRY_VERSION=<new> SOCKET_PATCH_YARN_E2E_REQUIRED=1`, plus `SOCKET_PATCH_YARN_BERRY_EOL=crlf`).
7. Zero-install `--immutable-cache` YN0056 is a docs gap in known-non-bugs (never filed). Don't file it unless that line is removed.

Harness tips: (run 57) the Python mock in run 57 serves paid/free tiers by a `mode` file (paid, nopaid, freeonly, withdrawn); answer batch only for the purls asked. (run 56) for vendored cells, a throwaway local test file calling `prebuilt_common::prepare_command` with `vendor --offline --cwd $SCRATCH_DIR` gives a working vendoring service; delete it afterwards.

## Known non-bugs

Full list: `known-non-bugs/yarn-berry.md` (search it with `git grep`). The ones most likely to be re-filed:

- Yarn 2/3 (cacheKey 7/8) are refused by hosted and vendored mode; agent mode works.
- PnP projects with a `.pnp.cjs` are refused in every mode with `yarn_pnp_unsupported`.
- v5 rollback/remove/list treat only `patch.socket.dev`, `--patch-server-url` or the mirror base as hosted pins; a mock host without the flag, or a mirror pin with `SOCKET_PATCH_MIRROR_URL` unset, reads as "Manifest not found" / "No patches in this project" (documented).
- v5 `rollback` drops the agent manifest entry, so a later `apply` is a no-op.
- The default `scan` mode is hosted; pass `--mode agent` for the manifest flow.
- Hosted vex on a tree that wasn't reinstalled reports `not_applied` (correct).
- An uppercase scheme in `SOCKET_PATCH_MIRROR_URL` (`HTTP://`) is a usage error (exit 2); an uppercase host works.
- Hosted deleted-`resolutions` with the lock pin kept → `redirect_yarn_berry_resolutions_conflict` (correct refusal, run 52). Same-name `https:`/`file:` copy → `shared_descriptor` (fail-closed).
- Mixed CRLF/LF `yarn.lock` is refused by both modes (`*_mixed_line_endings`).
- `compressionLevel: mixed` / non-zero is refused (`*_cache_unsupported`).
- Zero-install committed `.yarn/cache`: hosted is lock-only and the cache entry is replaced on install (documented).
