[agent] Progress ledger for the scheduled Yarn Berry (2+) bug-hunt routine (label pm:yarn-berry).

Last run: 2026-12-31 (run 66), main `585a105` (unchanged since run 60), release v5.2.0, newest yarn 4.19.0 (v3 tag 3.8.7).

Open `bughunt` issues: #2369 (mirror warnings, run 50), #2415 (`pinChanged` false on a newly added descriptor, run 51; reproduces on `585a105`), #2994 (`${VAR}` catalog range, run 60), #3031 (undo keeps a `yarn remove`d descriptor when only an rc catalog/packageExtensions entry still declares the package, run 61), #3065 (pin-time node-gyp prune drops an entry a `catalog:` dep needs, run 62). Open PR #2973 (catalog in an rc above the project, #2968) does not cover #2994. Mock: strip `?capabilities=…` before routing POSTs; a reference `status` override tests withdrawn pins. The tarball artifact needs the real `sha512` of the served tgz (else `npm_manifest_unavailable`). `vex` takes `-O` for the output file (`-o` is `--org`) and needs `--product` without a package.json name. Pass `--patch-server-url <mock> --api-url <mock> --org test-org --api-token fake` to EVERY command.

Serve `/patches/blob/<git-sha256>` (orig + patched) or agent rollback fails `missing_blob`. SIGKILL: `strace -f -e trace=rename -e inject=rename:delay_enter=1500000`, kill -9 at the Nth `rename(`. Yarn via `corepack yarn@X` with `NODE_USE_ENV_PROXY=1 COREPACK_NPM_REGISTRY=https://registry.npmjs.org` (repo.yarnpkg.com unreachable). The Python mock serves `/v0/orgs/<org>/patches/{batch,by-package,package,view,blob}`, the tarball, `/upstream/npm/<uuid>.json` (`name`,`version`,`yarnBerry10c0`,`integrity` of the registry archive; hosted rollback needs it) and any `<base>/patch/...` path as a mirror (different port; answer HEAD; scoped purls as `pkg:npm/@scope/…`). JSON shapes: `crates/socket-patch-cli/tests/e2e_redirect_yarn_berry_build.rs`; checksum from a bootstrap `file:./patched.tgz` install. Set `YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1`.

## Coverage matrix

Linux only. Versions are yarn releases; date is the last pass; linker node-modules unless noted.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common path: scan, fresh `--immutable --check-cache`, vex, rollback byte-exact | pass 4.19.0 (2026-12-17); `hardlinks-global` store pristine (2026-12-27); 3.8.7, 2.4.2 (2026-12-15); 4.0.2 (2026-12-05) | pass 4.19.0 catalog workspace, hardened, `--revert` byte-exact (2026-12-27); 4.0.2 (2026-12-05) | pass 4.19.0 catalog + named catalog workspace, both linkers, hardened (2026-12-27); two projects below a git root (2026-12-15); 4.0.2 (2026-12-01) |
| Patch mirror (`SOCKET_PATCH_MIRROR_URL`, new since v5.1.0) | n/a | mirrored hosted pin → `vendor` takeover + `--revert` byte-exact: pass 4.19.0 (2026-11-27) | withdrawn sweep on a mirror pin (2026-12-29); paid A → free B (new UUID) re-pin on the mirror: `pinChanged: true`, no trace of A, hardened immutable patched, vex, rollback byte-exact 4.19.0 (2026-12-31); pass 4.19.0, 4.0.2: workspace pin, install, re-scan, rollback, catalogs, mirror refusals (two false warnings: fail #2369), `repair`/`scan --prune` byte-identical (2026-11-27..12-07) |
| Yarn 2/3 (cacheKey 7/8) | pass apply + rollback 2.4.2, 3.8.7 (2026-11-27) | refused by design (2026-11-27) | refused by design (2026-11-27) |
| PnP refusal (`.pnp.cjs`, `${}` linker, `.env.yarn`) | real 4.19.0 `"${LINKER:-pnp}"` + `.env.yarn`: node-modules patches, pnp refused (2026-12-07); e2e safety suite 26/26 (2026-11-29) | same (2026-12-07) | same (2026-12-07); real PnP 4.19.0 refused `yarn_pnp_unsupported` (2026-11-29) |
| Workspaces, `catalog:`, member adds, aliases | pass 4.19.0 from root: catalog root + member range + member `npm:` alias + nested 0.5.4 copy (2026-12-17) | e2e workspaces CRLF 4.19.0 (2026-11-29); named catalog + member range: `vendor` + `--revert` byte-exact 4.19.0 (2026-12-19) | catalog + member range on one entry (#2935), named/quoted catalogs, pnpm linker: pin, immutable, vex, rollback/`remove` byte-exact 4.19.0 (2026-12-19); catalog `npm:` alias skipped (documented); `${VAR}` catalog range: fail #2994 (also v5.2.0); member `yarn remove` of the plain-range member (catalog left), then rollback/remove/`vendor --revert`: fail #3031 (also v5.2.0) |
| User `packageExtensions` declaring the pinned package (`is-number@*` → `left-pad: ^1.3.0`) | n/a | extension-only and extension + root range: `vendor`, immutable `--check-cache`, `--check`, `--revert` byte-exact 4.19.0 (2026-12-21) | same two shapes: pin, immutable `--check-cache`, re-scan `pinChanged: false`, rollback byte-exact 4.19.0 (2026-12-21); root `yarn remove` then rollback: fail #3031 |
| Renamed copies (`portal:`/`link:`/`file:`/`exec:`/`github:`) | n/a | `github:`+`exec:`: copies skipped with reason, vex omits: pass 4.19.0 (2026-12-07) | all five: `redirect_copy_unpatched`, vex fails closed, rollback byte-exact 4.19.0 (2026-12-07) |
| Custom registry / `npmScopes` / env registry rollback | n/a |  custom `npmRegistryServer`: takeover, lock churn, `--revert` → immutable install pass 4.19.0 (2026-12-05) | custom `npmRegistryServer` pin, rollback byte-exact with npmjs unreachable (upstream doc 404 → `hosted_restore_refused`, nothing written; remedy gap is #2765) 4.19.0 (2026-12-29); cold install (2026-12-05); scoped pkg + `npmScopes` token + `npmAlwaysAuth`: no auth to patch host 4.19.0 (2026-11-29) |
| compressionLevel, CRLF / mixed EOL, BOM, zero-install cache | CRLF: e2e 4.19.0 (2026-11-29) | CRLF e2e 4.19.0 (2026-11-29); BOM `.yarnrc.yml` + `mixed` refused (2026-12-03) | compressionLevel quoted/`${}`/comment pass, `mixed`/`9` refused, 4.19.0; CRLF e2e (2026-11-29); BOM `.yarnrc.yml` pin/install/rollback pass (2026-12-03) |
| Takeovers (hosted↔vendored), interrupts (SIGKILL), journals | n/a | hosted→vendored + `--revert` byte-exact (2026-11-29); SIGKILL mid-`vendor` → journal replay (2026-12-05); SIGKILL mid takeover → `vendor_commit_recovered`: pass 4.19.0 (2026-12-15) | vendored→hosted + rollback (2026-11-29); SIGKILL between hosted's renames: re-scan or `yarn install` completes it: pass 4.19.0 (2026-12-07) |
| Unreadable vendor ledger (#2250); missing / tampered vendored tgz; gitignore rules | n/a | `vendor_state_unreadable`, nothing written (2026-11-27); deleted or appended tgz → `--check` exit 1 (`vendor_artifact_missing` / `vendor_sha256_mismatch`), the named `repair` restores the served bytes, hardened immutable patched; root `*.tgz` / `.git/info/exclude *.tgz` re-included, `.socket/` / `vendor/` / `core.excludesFile` → `vendor_artifact_gitignored` 4.19.0 (2026-12-31) | n/a |
| Repo berry e2e suites (redirect, vendor, pnpm linker, workspaces, PnP safety) | 74/74 pass 4.19.0 LF + 48/48 CRLF (2026-12-15, `47afb28`; the 2.4.3 legacy legs can't fetch yarn here) | same | same |
| Credential redaction in yarn.lock quotes (#2445) | n/a | pass 4.19.0 (2026-12-03) | pass 4.19.0 (2026-12-03) |
| Zero-install `.yarn/cache` + `yarn install --immutable --immutable-cache` | n/a | YN0056 after the pin, no warning: known docs gap (re-confirmed 4.19.0, 2026-11-27) | same |
| Lock churn after pin (`yarn add`/`yarn up`) → rollback | n/a | root `yarn add` + range change, and member `workspace add`, then `--revert`: pass 4.19.0 (2026-12-05) | pass 4.19.0 (2026-11-29); workspace rollback byte-exact 4.19.0 (2026-12-01) |
| `details.pinChanged` (new since v5.1.0, #2307) | n/a | n/a | fresh pin true, re-run false, sibling added, UUID update, `get <uuid>`, dry run, workspace, mirror, pnpm linker: pass 4.19.0 + 4.0.2 (2026-12-01..03); member adds a new range onto a pin → false: fail #2415 |
| Withdrawn pin sweep (reference `withdrawn`) | n/a | not swept (hosted-only by contract) 4.19.0 (2026-12-15) | catalog workspace, hardened (2026-12-27); paid A withdrawn + free B in one scan, B `pending_build`, `get <withdrawn uuid>` writes nothing: pass 4.19.0 (2026-12-25); mirror pin (2026-12-29) |
| SIGKILL mid hosted `rollback` | n/a | n/a | orphaned lock pin, documented non-bug (re-confirmed 4.19.0, 2026-12-13) |
| `report`, `vex --grype-config`; global `-g` | `-g` pass 4.12.0 (pre-v5) | untested | pass 4.19.0 (2026-11-29); `-g` refused |
| Vendored digit-led prerelease (#2567) | n/a | `react@19.0.0-rc-…`: vendor, immutable, `--check`, vex, `--revert`: pass 4.19.0 (2026-12-09) | pin, immutable, vex, re-scan no-op, rollback byte-exact (2026-12-13) |
| Stale verdict vs lockfiles below `--cwd` (#2632) | pass 4.19.0 (2026-12-13) | n/a | n/a |
| Vendored project without committed `.socket/blobs/` (#2595) | n/a | fresh checkout `--immutable --check-cache` + `apply --offline` exit 0 "1 vendored": pass 4.19.0 (2026-12-11) | n/a |
| Agent stale-patch skip (#2515), aliases, nested member copies | pass 4.19.0 (2026-12-09) | n/a | n/a |
| Native pkg pin (node-gyp prune) + `catalog:` sharing a node-gyp subtree descriptor | n/a | fail #3065 (4.19.0, 2026-12-23) | fail #3065 (also v5.2.0); same shape with a direct range passes (2026-12-23) |
| Agent pnpm linker + custom `pnpmStoreFolder` | pass 4.19.0 workspace, store path with a space, rollback byte-exact (2026-12-09) | n/a | n/a |
| Paid pin vs no paid access (#2600), superseded agent record (#2588) | #2588 `patch_superseded`: pass 4.19.0 (2026-12-13) | n/a | #2600 lock byte-identical (`forbidden`), vex fails closed: pass 4.19.0 (2026-12-13) |
| Reference `npmPackageJson` (#2627) | n/a | scoped string `bin`, `--revert` byte-exact 4.19.0 (2026-12-17) | plain, BOM, scoped `bin`: lock = download path, rollback byte-exact 4.19.0 (2026-12-27) |
| `--cwd` spellings (#2887) | pass 4.19.0 (2026-12-17) | n/a | pass 4.19.0 (2026-12-17) |
| Mixed-case legacy name (`JSONStream@1.3.5`) | pass 4.19.0 incl. pnpm linker (2026-12-25) | pass (2026-12-25) | pass, pnpm linker (2026-12-25); lowercase purl `rollback` → `patch_not_found` |
| Range spellings: `latest`, `>=1.2.0 <2`, `1.x`, `*`, `~1.3`, `a \|\| b`, `npm:left-pad@<range>` | n/a | `latest`, `>=1.2.0 <2`: vendor, immutable, `--check`, `--revert` byte-exact 4.19.0 (2026-12-25) | all seven: pin, immutable, re-scan no-op, rollback byte-exact 4.19.0 (2026-12-25) |
| Agent record superseded by a hosted pin (#2620) | pass 4.19.0 (2026-12-17) | n/a | same |
| CI follow-ups after a pin: `yarn dedupe --check`, `install --mode=update-lockfile`, `workspaces focus --production` (3-range workspace) | n/a | lock untouched, patched, `--revert` byte-exact 4.19.0 (2026-12-29) | same (2026-12-29) |
| Yarn upgrade across checksum spellings (pin on 4.0.2 bare hex → 4.19.0 `10c0/`) | n/a | `vendor` on 4.0.2, `yarn install` on 4.19.0 (lock v8→v10), hardened immutable, `--check`, vex, `--revert` keeps the `10c0/` spelling, immutable passes (2026-12-31) | re-scan `pinChanged: false`, rollback byte-exact on both sides, immutable `--check-cache` (2026-12-29) |
| User `patch:` on a dependent (`line-numbers` → `left-pad ^1.0.1`) | n/a | vendor, hardened immutable, both patches load, `--revert` byte-exact 4.19.0 (2026-12-29) | pin, hardened immutable, vex, re-scan no-op, rollback byte-exact; pnpm linker too (2026-12-29) |
| Yarn 4 defaults (global cache on) | apply, reinstall + `apply`, rollback; cache zip pristine 4.19.0 (2026-12-29) | hardened immutable, `--revert` byte-exact (2026-12-29) | immutable `--check-cache` (2026-12-29) |
| `report` / `list` / `repair` | n/a | `report` names vendored mode (2026-12-29) | `report` by name (hosted) and by UUID after rollback, no package names sent; `list`, `repair` (2026-12-29) |

## Backlog

1. #3065 follow-ups: named catalog, member `catalog:`, pnpm linker, `node-gyp: latest` in the catalog. Re-check #3031 when fixed (catalog, named catalog, packageExtensions; rollback/remove/`vendor --revert`; pnpm linker untested). #2994 follow-ups once fixed: named catalog with `${}`, `.env.yarn`-only var (known limitation #1611), vendored revert. Re-check #2369, #2415, #2994 once fixes land; when PR #2973 merges, re-run the catalog-in-parent-rc shape and the #2994 repro together.
2. Other readers of lock `dependencies:` maps that miss `catalog:` spellings (beyond #3065's prune): #2691's prune, a member `yarn remove` after a catalog pin.
3. Vendored on the pnpm linker after a yarn upgrade (4.0.2 → 4.19.0), and a `repair` of a missing tgz on a workspace (member `file:` wiring).
4. Re-run the repo berry e2e suites on the next yarn release (`SOCKET_PATCH_YARN_BERRY_VERSION=<new> SOCKET_PATCH_YARN_E2E_REQUIRED=1`, plus `SOCKET_PATCH_YARN_BERRY_EOL=crlf`).
5. Keep running a cold hardened `--immutable` fresh install (`YARN_ENABLE_HARDENED_MODE=1`) on every hosted/vendored cell.
6. Zero-install `--immutable-cache` YN0056: a known-non-bugs docs gap; don't file it.

Harness tips: (run 64) load the fixture table once; reloading it per request races in a threaded server (tiny `uuid`/`tier` files read per request are fine, run 66). (run 65) a ~70-line Python mock (`phase` file = reference status, `noup` file 404s the upstream doc, `/reg/` = a fake custom registry, `/telemetry` logs `report`) + a fixture script rebuild in ~10 min; run two instances on different ports (patch server, mirror/registry) with Bash `run_in_background`. A scoped package needs a second mock (leaf `<unscoped>-<ver>.tgz`). Plain `vendor` after a mock hosted pin is the vendored setup. If `cargo` says the toolchain lacks it, `rustup toolchain uninstall 1.93.1` and reinstall (run 62). Rebuild fixtures from a script (auto mode blocks `git clean`).

## Known non-bugs

Full list: `known-non-bugs/yarn-berry.md` (search it with `git grep`). The ones most likely to be re-filed:

- Yarn 2/3 (cacheKey 7/8) are refused by hosted and vendored mode; agent mode works.
- PnP projects with a `.pnp.cjs` are refused in every mode with `yarn_pnp_unsupported`.
- v5 rollback/remove/list treat only `patch.socket.dev`, `--patch-server-url` or the mirror base as hosted pins; a mock host without the flag, or a mirror pin with `SOCKET_PATCH_MIRROR_URL` unset, reads as "Manifest not found" / "No patches in this project" (documented).
- Hosted deleted-`resolutions` with the lock pin kept → `resolutions_conflict` (correct); same-name `https:`/`file:` copy → `shared_descriptor`.
- `scan` (any mode) from a hoisted workspace member: "No packages found. Run your package manager's install first." (one-project model, npm/classic/Bun the same; known-non-bugs line 81).
- Mixed CRLF/LF `yarn.lock` is refused by both modes (`*_mixed_line_endings`).
- `compressionLevel: mixed` / non-zero is refused (`*_cache_unsupported`).
- Zero-install committed `.yarn/cache`: hosted is lock-only and the cache entry is replaced on install (documented).
- A workspace member named like the patched package (`left-pad@1.3.0`): agent refuses it as first-party source and exits 1 (→ #2561), vendored `vendor_override_conflict`, hosted `entry_not_found` skip (run 65).
