[agent] Progress ledger for the scheduled vlt bug-hunt routine (label pm:vlt).

Last run: 2026-12-15, main `0f72d1d` (v5.2.0 + 96 commits; #2805 / #2835 rewrote hosted vlt pin validation), release v5.2.0, newest vlt **1.10.0** (no new release since 2026-12-08).

Method: real vlt (`scripts/install-vlt.sh <ver> <prefix>`) against a local Node mock of the npm registry plus the patch API: the `mock.mjs` in #1494 (left-pad + right-pad 1.3.0, patchable), started on :18555 (registry) and :18556 (`SOCKET_PATCH_SERVER_URL`, `SOCKET_API_URL`), `SOCKET_NPM_REGISTRY` = :18555, `vlt.json` `config.registries.npm` = :18555. Add a non-patchable `wrapper@1.0.0` → `left-pad@1.3.0` for transitive shapes and a patchable scoped `@sc/pad@1.3.0` (tarball `/@sc/pad/-/pad-1.3.0.tgz`). Pre-1.0.10 vlt needs scalar `config.registry`; 0.0.0-x has no `--allow-scripts`. Clear the vlt XDG cache when you switch mock variants (it is keyed by URL). Isolate vlt's XDG dirs per project, outside the project. Run `vlt install` / `vlt ci` with `--allow-scripts :scripts` (the sandbox blocks vlt's security-data fetch). Oracle: `require('left-pad')` prints `patched` / `pristine`. Kill mocks with `pkill -f '^node .*mock[.]mjs'`. `vex --json` needs `-O <file>`. Capstone cache pre-fill (sandbox): left-pad 1.3.0 / 1.2.0, @isaacs/string-locale-compare 1.1.0, debug 4.3.4, ms 2.1.3 / 2.1.2, semver 7.6.0, use-sync-external-store 1.2.0, fsevents 2.3.3, lru-cache 6.0.0, yallist 4.0.0, react 17.0.2 / 18.2.0 / 18.3.1, loose-envify 1.4.0, js-tokens 4.0.0, object-assign 4.1.1. Release binaries download from the GitHub release assets (`socket-patch-x86_64-unknown-linux-gnu.tar.gz`). Linux only (probe branches off by instruction). Real-vlt capstones: `cargo test --release -p socket-patch-cli --test <suite> --no-run`, then `<bin> vlt_pinned_matrix --ignored` with `SOCKET_PATCH_VLT_E2E_JS` / `_VERSION` / `_REQUIRED=1` / `_SOCKET_BIN`, checked with `scripts/check-vlt-legs.py`. The harness cannot reach npmjs from Rust in the sandbox, so pre-fill `/tmp/socket-patch-test-caches/vlt-e2e-registry/v1/<name+scope>@<ver>.{json,tgz}` with curl (the packument `versions[ver]` and the tarball).

## Coverage matrix

Cells tested before 2026-11-11 count as untested for the release (see INSTRUCTIONS). Mock variants used 2026-12-11: `bundler@1.0.0` with `bundleDependencies: [left-pad]` and `BOMS=outer,inner,dep` (BOM on the bundling parent, the bundled copy, the target's own package.json). Mock variants: `VER=` (left-pad / right-pad at another version, e.g. `1.3.1-0`), `left-pad@1.1.0` extra, right-pad with `peerDependencies: {left-pad: *}` (peer instance), and `UUIDL=` / `PTXT=` (a second patch for left-pad, to supersede) used 2026-12-09. Mock variants used 2026-12-03 (each on its own port pair so the vlt cache never mixes them): `WW=1` (world-writable tarball + `mode: "0644"` permissions-only patch), a `postinstall` variant, `NO_ALT=` (brotli), and an uppercase / prerelease pair (`JSONStream@1.3.0`, `pre-pad@1.0.0-rc.1`).

| Workflow (Linux) | Hosted | Vendored | Agent |
| --- | --- | --- | --- |
| Common path, 2 root deps: scan → `vlt ci` → patched → vex → re-run → rollback → `vlt ci` pristine | pass 1.10.0 on `0f72d1d` (2026-12-15), 1.9.0 / 1.8.2 / 1.4.0 / 1.2.0 (2026-12-05); rollback note false: #2323 | pass 1.10.0 on `0f72d1d` (2026-12-15); rollback note false: #2323 | pass 1.10.0 on `0f72d1d` (2026-12-15) |
| Workspace (root + 2 members, member alias `npm:left-pad`, `workspace:*` edge), full common path | pass 1.4.0 / 1.0.10 on `72718c8` (2026-12-07), 1.9.0 (2026-11-27) | pass 1.4.0 / 1.0.10 (2026-12-07), 1.9.0 (2026-11-27) | pass 1.4.0 / 1.0.10 (2026-12-07), 1.9.0 (2026-11-27) |
| Transitive target (`wrapper` → left-pad), alone and beside a direct dep | pass 1.10.0 (2026-12-13), 1.9.0 (2026-11-27) | refused `vendor_vlt_transitive_unsupported`, untouched (documented; 2026-11-27) | pass 1.9.0 (2026-11-27) |
| Rollback note accuracy (`reinstall_required`) | fail #2323 (1.2.0 … 1.10.0; still on `0f72d1d` 2026-12-15) | fail #2323 | n/a |
| `vlt deploy` (vlt ≥ 1.7.0), root, `-w` member, transitive pin | pass 1.10.0 `-w` members incl. alias + `workspace:*` (2026-12-13), 1.9.0 incl. transitive (2026-12-01) | fail #2374 (still on `0f72d1d` with 1.10.0, 2026-12-15); hosted 1.10.0 pass | output pristine, expected (2026-11-29) |
| Scoped name (`@sc/pad`, DepID `~npm~@sc+pad`), path with spaces / unicode | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) |
| Mode switches (hosted↔vendored, agent→hosted, vendored→agent, hosted→agent) → rollback | pass 1.9.0 (2026-12-01) | pass (2026-12-01) | pass (2026-12-01) |
| After patching: `vlt install`, add a dep, uninstall a patched dep (+ `--prune` remedy); lockfile-only checkout | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | lockfile-only skips with a hint (2026-12-01) |
| Older eras: rc.5 (lock v0), 0.0.0-20 (lock v0), rc.14 | pass rc.5; 0.0.0-20 advisory + `modifiers` remedy works; rc.14 blocked (its `vlt ci` ignores `config.registry`) (2026-12-01) | pass rc.5, 0.0.0-20 (2026-12-01) | pass rc.5, 0.0.0-20 (2026-12-01) |
| Cross-version lock (1.0.10 ↔ 1.10.0, and 1.0.10 ↔ 1.9.0) | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) | n/a |
| Hosted rotated grant (same server, new UUID) + unchanged second pin; big workspace (alias, `workspace:*`, scoped, 2 transitive wrappers, non-patchable 2nd version) | pass 1.10.0 / 1.0.10 / 0.0.0-20 (+`modifiers`) on `0f72d1d` (2026-12-15) | big workspace refuses `vendor_vlt_transitive_unsupported` (documented) | pass 1.10.0 (2026-12-15) |
| Lock layout: CRLF; Prettier / 2-space / tab / minified | CRLF pass; re-laid refused as documented, but the `vlt install` remedy fails (only `vlt ci` re-saves): #2889 (1.0.10 / 1.3.8 / 1.10.0, 2026-12-15) | same refusal and remedy text: #2889 | n/a |
| `scan --dry-run` in each mode | pass, tree byte-identical (2026-12-15) | pass (2026-12-15) | pass (2026-12-15) |
| `pnpm-workspace.yaml` workspaces, nested non-member dirs (#1564 / #1584 fixed) | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | pass 1.10.0 incl. alias member (2026-12-13) |
| Named registries (+ userinfo credentials in `vlt.json`, #2445 redaction) | skip + hint pass; following "use agent mode" gives a working hosted + agent mix, rollback clean (2026-12-03) | refusal pass, no credential printed (2026-12-03) | pass (2026-12-03) |
| `vlt build` / plain `vlt install` / plain `vlt ci` (default script policy) right after a scan | pass: build installs nothing (as warned), install + frozen → patched, vex 0 (2026-12-05); `postinstall` pkg with scripts blocked: install / ci patched, `vlt build` builds patched bytes, rollback + build pristine (2026-12-07) | pass 1.10.0: `vlt build` leaves pristine (scan says run `vlt install`), plain install / frozen / ci → patched, vex 0 (2026-12-09) | n/a |
| Lifecycle scripts (`postinstall`; `preprepare` / `postprepare`, #1633 fixed) | pass 1.9.0: `vlt ci` / `vlt install` build the patched bytes, rollback rebuilds pristine (2026-12-03) | refused with a working "use --mode hosted" remedy (2026-12-03) | n/a |
| Brotli `tar.br` alternates (`NO_ALT=`) | pass 1.9.0 incl. frozen; rollback restores `.tgz` (#941, not_planned) (2026-12-03) | pass 1.9.0, rollback restores `tar.br` (2026-12-03) | pass (2026-12-03) |
| Peer instance (`~peer.<hex>`, workspace of 2 members; vlt 1.10.0 keeps one peer context), graph modifiers | pass 1.10.0 (2026-12-09) | pass 1.10.0, single peer context (multi-context refusal documented) (2026-12-09) | pass 1.10.0, `apply` after `vlt ci` patches both members (2026-12-09) |
| Agent added file under a shipped empty dir | n/a | n/a | fail #862 (needs-human) |
| Global mode `-g` (npm prefix, vlt project in cwd) | refused, documented (2026-12-03) | refused, documented (2026-12-03) | pass, project lock untouched (2026-12-03); `vex -g` product handed to npm |
| Interrupted scan (SIGKILL sweep) | pass: lock always valid JSON, re-run + `vlt ci` patched; killed between lock rewrite and heal, a plain `vlt install` keeps pristine copies and `vex` refuses them (exit 1) (2026-12-03) | fail #2535: first-run kill after the journal → `rollback` / `remove` / `apply` don't replay, `vlt ci` broken; re-scan / `repair` / `vendor` recover. SIGINT always completes the commit (2026-12-05). SIGKILL sweep of vendored `rollback` / `vendor --revert` (1-20 ms, 76 kills each): mid-purl windows leave `vlt ci` out of sync, but a re-run (or `vlt install` then `rollback`) always recovers to pristine (2026-12-07) | n/a |
| Stale manifest record (#2515): agent record, project moves to another version (`vlt install left-pad@1.1.0`) | n/a (no manifest) | n/a (no manifest; `apply` says so) | pass 1.10.0 from a workspace member dir (member `.socket`), plain and alias `npm:left-pad@1.1.0`: apply / check / scan skip stale exit 0, `--prune` clears (2026-12-09); pass 1.9.0: `apply` / `apply --check` / default `scan` skip `patch_stale` exit 0, `scan --prune` remedy works; no false stale in a 2-version workspace, lockfile-only checkouts on lock v0 (rc.5, 0.0.0-20) and v1 (2026-12-07) |
| DepID edge: uppercase name, prerelease version (incl. `1.3.1-0`, `19.0.0-rc-66855b96-20241106`, #2539 shapes) | pass 1.10.0 `1.3.1-0` (2026-12-09), 1.9.0 (2026-12-03) | pass 1.10.0 both: vex, `vendor --check`, `scan --prune`, rollback (2026-12-09) | pass (2026-12-03) |
| Agent record superseded by a newer hosted patch (#2588) | record at root: pass 1.10.0 (2026-12-11); record in a **member** `.socket` (agent run from the member, hosted from root): fail #2701 (apply / check / rollback / vex exit 1; still on `0f72d1d` after #2620, 2026-12-15) | n/a | (agent side of the same cell) |
| BOM (+CRLF) package.json: root, workspace members, the dependency's own, a bundling parent and its bundled copy (#2636) | pass 1.10.0: bytes kept, rollback byte-identical, bundled copy warned + vex refuses (2026-12-11) | pass 1.10.0 (same, 2026-12-11) | pass 1.10.0, bundled copy patched too (2026-12-11) |
| Stale rule vs a sibling vlt project's lock below `--cwd` (#2632) | n/a | n/a | pass 1.10.0: unlocked-but-locked sibling not stale (exit 1 not-found like npm), `--prune` keeps it; control at another version → stale (2026-12-11) |
| Legacy `.socket/blob/` folder (cead598 / #2594) | n/a | untested | pass 1.10.0: `apply --offline` reads it with the warning, `repair --offline` copies, warning gone (2026-12-09) |
| Agent permissions-only patch (#2433 `mode`) | n/a | n/a | moot on vlt: vlt extracts every file 0644 under umask 022; CoW keeps the cache link intact (2026-12-03) |
| Real-vlt capstones (leg checker) | `e2e_redirect_vlt_build` pass 1.10.0 + 1.3.8 on `0f72d1d` (2026-12-15; #2777 fixed by #2816) | `e2e_vendor_vlt_build` pass 1.10.0 + 1.3.8 (2026-12-15) | `e2e_vlt`, `mode_migration_vlt`, `e2e_safety_vlt` pass 1.10.0 on `c93ae85` (2026-12-13) |
| Optional dependency, then plain `vlt install` | hosted: plain install keeps the pristine optional copy, as warned; `vlt ci` remedy pass 1.3.8 / 1.10.0 (2026-12-15) | pass 1.3.8 / 1.10.0: plain install relinks, text matches (#2777 fixed, 2026-12-15) | n/a |
| `VLT_STORE_LINKER` hardlink / auto / copy / unpack, shared cache | pass 1.10.0 hardlink (2026-12-13) | pass 1.10.0 hardlink (2026-12-13) | pass 1.10.0, CoW breaks the store hardlink, store + other projects pristine (2026-12-13) |
| `get` (uuid / purl / name), `remove <purl>` | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) |
| Odd npm names (`x.y_z`, `pad~x`, legacy `pad!x`) | pass; `pad!x` refused as not a plain name (deliberate) (2026-12-13) | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) |
| macOS / Windows | untested (probes off) | untested | untested |

## Backlog

1. #2889 / #2323 / #2374 / #2535 / #2701 once fixed: re-verify. For #2323, also `remove`, `vendor --revert` and a mixed hosted + vendored project. For #2535, also a second vendored run killed, and the `--json` envelopes. For #2701, also `remove` from the member.
2. The other three capstones (`e2e_vlt`, `mode_migration_vlt`, `e2e_safety_vlt`) on `0f72d1d`, and all five on 1.0.10 / rc.5 / 0.0.0-20 and with `SOCKET_PATCH_VLT_E2E_STORE_LINKER=hardlink`. The cache pre-fill list is in Method.
3. Hosted competing patches: two patches for one `name@version` in one batch, or a patch losing on another release (#2805 fixtures `competing-pins` / `conflicting-grants`) with a real vlt install. Needs a mock that returns 2 patches per purl.
4. Hosted workspace + rotated grant from a member's agent record (#2701 shape) once #2701 is fixed.
5. `repair` from a member with an alias dependency (needs a mock that serves diff archives).
6. #2632 sibling-lock rule inside a vlt workspace (member lock vs root lock), and with lock v0 (rc.5).
7. #862 once `patch/rollback.rs` changes (rebuild the `ADD=1` / `EMPTYDIR=1` mock).
8. Two peer contexts for one target: vlt 1.9.0 and 1.10.0 collapse them, so retry on an older 1.x (1.2.0) or a newer vlt.

## Known non-bugs

Full list: `known-non-bugs/vlt.md` (search it with `git grep`). Most likely to be re-filed:

- Hosted pins are recognized only on `patch.socket.dev` or `SOCKET_PATCH_SERVER_URL`; a mock without it gives "Manifest not found".
- vlt cold-cache "Failed to fetch security data" in the sandbox: use `--allow-scripts :scripts`.
- A hosted scan or rollback deletes the stale store copies, so `require` fails until `vlt ci` (documented, warned).
- Agent-mode patches disappear after `rm -rf node_modules && vlt ci` (expected).
- `vendor_vlt_transitive_unsupported` and `vendor_lock_entry_unsupported` (peer / modifier variants, named registries) are documented fail-closed refusals.
- A `vlt-lock.json` re-laid by Prettier / minified is refused (documented); only the remedy text is a bug (#2889).
- Hosted optional dep: plain `vlt install` keeps the pristine optional copy (warned, `vlt ci` remedy).
- #941 (brotli rollback restores gzip) was closed not_planned; don't re-file.
- Hosted refuses a legacy npm name with `!` (`pad!x`) as "not a plain npm name": deliberate, fail-closed.
