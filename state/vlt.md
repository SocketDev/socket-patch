[agent] Progress ledger for the scheduled vlt bug-hunt routine (label pm:vlt).

Last run: 2026-12-23, main `585a105` (unchanged since 2026-12-19), release v5.2.0, newest vlt **1.10.1** (no new release since 2026-12-17).

Method: real vlt (`scripts/install-vlt.sh <ver> <prefix>`) against a local Node mock of the npm registry plus the patch API: the `mock.mjs` in #1494 (left-pad + right-pad 1.3.0, patchable), started on :18555 (registry) and :18556 (`SOCKET_PATCH_SERVER_URL`, `SOCKET_API_URL`), `SOCKET_NPM_REGISTRY` = :18555, `vlt.json` `config.registries.npm` = :18555. Add a non-patchable `wrapper@1.0.0` → `left-pad@1.3.0` for transitive shapes and a patchable scoped `@sc/pad@1.3.0` (tarball `/@sc/pad/-/pad-1.3.0.tgz`). Pre-1.0.10 vlt needs scalar `config.registry`; 0.0.0-x has no `--allow-scripts`. Clear the vlt XDG cache when you switch mock variants (it is keyed by URL). Isolate vlt's XDG dirs per project, outside the project. Run `vlt install` / `vlt ci` with `--allow-scripts :scripts` (the sandbox blocks vlt's security-data fetch). Oracle: `require('left-pad')` prints `patched` / `pristine`. Kill mocks with `pkill -f '^node .*mock[.]mjs'`. The checkout walk below `--cwd` (bare hosted / vendored scans) runs only inside a git repo: `git init` + commit for multi-project shapes. `vex --json` needs `-O <file>`. Capstone cache pre-fill (sandbox): left-pad 1.3.0 / 1.2.0, @isaacs/string-locale-compare 1.1.0, debug 4.3.4, ms 2.1.3 / 2.1.2, semver 7.6.0, use-sync-external-store 1.2.0, fsevents 2.3.3, lru-cache 6.0.0, yallist 4.0.0, react 17.0.2 / 18.2.0 / 18.3.1, loose-envify 1.4.0, js-tokens 4.0.0, object-assign 4.1.1. Release binaries download from the GitHub release assets (`socket-patch-x86_64-unknown-linux-gnu.tar.gz`). Linux only (probe branches off by instruction). Real-vlt capstones: `cargo test --release -p socket-patch-cli --test <suite> --no-run`, then `<bin> vlt_pinned_matrix --ignored` with `SOCKET_PATCH_VLT_E2E_JS` / `_VERSION` / `_REQUIRED=1` / `_SOCKET_BIN`, checked with `scripts/check-vlt-legs.py`. The harness cannot reach npmjs from Rust in the sandbox, so pre-fill `/tmp/socket-patch-test-caches/vlt-e2e-registry/v1/<name+scope>@<ver>.{json,tgz}` with curl (the packument `versions[ver]` and the tarball).

## Coverage matrix

Cells tested before 2026-11-11 count as untested for the release. Mock variants: the #1494 `mock.mjs`; a multi-patch mock (`mock2.mjs`, 2026-12-17: left-pad 1.3.0 with two competing patches by `publishedAt`, a patchable left-pad 1.1.0, `@sc/pad`, `JSONStream`), `bundler` + `BOMS=` (12-11), `VER=` / peer right-pad / `UUIDL=` `PTXT=` (12-09), `WW=1`, `postinstall`, `NO_ALT=`, uppercase / prerelease (12-03). Give each mock variant its own port pair so the vlt cache never mixes them.

| Workflow (Linux) | Hosted | Vendored | Agent |
| --- | --- | --- | --- |
| Common path, 2 root deps: scan → `vlt ci` → patched → vex → re-run → rollback → `vlt ci` pristine | pass 1.10.1 / 1.10.0 on `a71ed5c` (2026-12-17), 1.7.0 / 1.2.0 on `585a105` (2026-12-19), 1.4.0 workspace (root 1.3.0 + member 1.2.0 / right-pad) (2026-12-21); rollback note false: #2323 | pass 1.10.1 / 1.10.0 (2026-12-17), 1.7.0 / 1.2.0 (2026-12-19), 1.4.0 workspace incl. `vendor --check` (2026-12-21); rollback note false: #2323 | pass 1.10.1 / 1.10.0 (2026-12-17), 1.4.0 workspace, cache untouched (2026-12-21) |
| Workspace (root + 2 members, two patched left-pad versions, member alias `npm:left-pad`, `workspace:*`), full common path | pass 1.10.1 on `a71ed5c` (2026-12-17) | pass 1.10.1 (2026-12-17) | pass 1.10.1 (2026-12-17) |
| Transitive target (`wrapper` → left-pad), alone and beside a direct dep | pass 1.10.0 (2026-12-13), 1.9.0 (2026-11-27) | refused `vendor_vlt_transitive_unsupported`, untouched (documented; 2026-11-27) | pass 1.9.0 (2026-11-27) |
| Rollback note accuracy (`reinstall_required`) | fail #2323 (`remove` accurate) | fail #2323, also `vendor --revert` | n/a |
| `vlt deploy` (vlt ≥ 1.7.0), `-w` members, transitive pin | pass 1.10.1 `-w` members incl. alias + 1.1.0 (2026-12-17), 1.9.0 transitive (12-01) | fail #2374 (still on `a71ed5c` / 1.10.1, 2026-12-17) | output pristine, expected |
| Scoped / uppercase / alias names (`@sc/pad`, `JSONStream`, `lp`), path with spaces + unicode | pass 1.10.1 on `a71ed5c` (2026-12-17) | pass 1.10.1 incl. `vendor --check` (2026-12-17) | pass 1.10.1 (2026-12-17) |
| Mode switches (hosted→vendored→agent→hosted on the 2-version workspace, frozen installs) → rollback | pass 1.10.1 (2026-12-17) | pass (2026-12-17) | pass (2026-12-17) |
| After patching: `vlt install`, add a dep, uninstall a patched dep (+ `--prune` remedy); lockfile-only checkout | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | lockfile-only skips with a hint (2026-12-01) |
| Older eras: rc.5 (lock v0, scalar registry), 0.0.0-20 (lock v0), rc.14 | pass rc.5 incl. alias 1.1.0 + competing patch (2026-12-17); 0.0.0-20 advisory + `modifiers` remedy (12-15); rc.14 blocked (ignores `config.registry`) | pass rc.5, 0.0.0-20 (2026-12-17) | pass rc.5, 0.0.0-20 (12-01) |
| Cross-version lock (1.0.10 ↔ 1.10.0, and 1.0.10 ↔ 1.9.0) | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) | n/a |
| Hosted rotated / competing grants (2 patches per purl → newest wins; `get <older uuid>` rotates back; CRLF lock), big workspace | pass 1.10.1 on `a71ed5c` (2026-12-17); big workspace 1.10.0 / 1.0.10 / 0.0.0-20 (12-15) | big workspace refuses `vendor_vlt_transitive_unsupported` (documented) | pass 1.10.0 (12-15) |
| Lock layout: CRLF; Prettier / 2-space / tab / minified | pass: refusal + both remedies (`vlt ci`, delete `node_modules` + `vlt install`) work, 1.10.1 / 1.0.10 (#2889 fixed by #2891, 2026-12-17) | pass (same, 2026-12-17) | n/a |
| `scan --dry-run` in each mode | pass, tree byte-identical (2026-12-15) | pass (2026-12-15) | pass (2026-12-15) |
| `pnpm-workspace.yaml` workspaces, nested non-member dirs (#1564 / #1584 fixed) | pass 1.9.0 (2026-12-01) | pass 1.9.0 (2026-12-01) | pass 1.10.0 incl. alias member (2026-12-13) |
| Named registries (+ userinfo credentials in `vlt.json`, #2445 redaction) | skip + hint pass; following "use agent mode" gives a working hosted + agent mix, rollback clean (2026-12-03) | refusal pass, no credential printed (2026-12-03) | pass (2026-12-03) |
| `vlt build` / plain `vlt install` / plain `vlt ci` (default script policy) right after a scan | pass: build installs nothing (as warned), install + frozen → patched, vex 0 (2026-12-05); `postinstall` pkg with scripts blocked: install / ci patched, `vlt build` builds patched bytes, rollback + build pristine (2026-12-07) | pass 1.10.0: `vlt build` leaves pristine (scan says run `vlt install`), plain install / frozen / ci → patched, vex 0 (2026-12-09) | n/a |
| Lifecycle scripts (`postinstall`; `preprepare` / `postprepare`, #1633 fixed) | pass 1.9.0: `vlt ci` / `vlt install` build the patched bytes, rollback rebuilds pristine (2026-12-03) | refused with a working "use --mode hosted" remedy (2026-12-03) | n/a |
| Brotli `tar.br` alternates (`NO_ALT=`) | pass 1.9.0 incl. frozen; rollback restores `.tgz` (#941, not_planned) (2026-12-03) | pass 1.9.0, rollback restores `tar.br` (2026-12-03) | pass (2026-12-03) |
| Peer instance (`~peer.<hex>`, workspace of 2 members; vlt 1.10.0 keeps one peer context), graph modifiers | pass 1.10.0 (2026-12-09) | pass 1.10.0, single peer context (multi-context refusal documented) (2026-12-09) | pass 1.10.0, `apply` after `vlt ci` patches both members (2026-12-09) |
| Agent added file under a shipped empty dir | n/a | n/a | fail #862 (needs-human) |
| Global mode `-g` (npm prefix, vlt project in cwd) | refused, documented (2026-12-03) | refused, documented (2026-12-03) | pass, project lock untouched (2026-12-03); `vex -g` product handed to npm |
| Interrupted scan (SIGKILL sweep) | pass: lock always valid JSON, re-run + `vlt ci` patched; a kill between lock rewrite and heal + plain `vlt install` keeps pristine copies, `vex` refuses them (2026-12-03) | fail #2535 (first-run kill after the journal; re-scan / `repair` / `vendor` recover; SIGINT completes, 2026-12-05). Vendored `rollback` / `vendor --revert` kill sweep: a re-run always recovers (2026-12-07) | n/a |
| Stale manifest record (#2515): agent record, project moves to another version | n/a (no manifest) | n/a (no manifest; `apply` says so) | pass 1.10.0 from a member dir, plain and alias (2026-12-09); 1.9.0 apply / check / scan skip `patch_stale` exit 0, `--prune` works, no false stale in a 2-version workspace, lockfile-only lock v0 / v1 (2026-12-07) |
| DepID edge: uppercase name, prerelease version (incl. `1.3.1-0`, `19.0.0-rc-66855b96-20241106`, #2539 shapes) | pass 1.10.0 `1.3.1-0` (2026-12-09), 1.9.0 (2026-12-03) | pass 1.10.0 both: vex, `vendor --check`, `scan --prune`, rollback (2026-12-09) | pass (2026-12-03) |
| Agent record superseded by a newer hosted patch (#2588) | record at root: pass 1.10.0 (2026-12-11); record in a **member** `.socket` (agent run from the member, hosted from root): fail #2701 (apply / check / rollback / vex exit 1; still on `0f72d1d` after #2620, 2026-12-15) | n/a | (agent side of the same cell) |
| BOM (+CRLF) package.json: root, workspace members, the dependency's own, a bundling parent and its bundled copy (#2636) | pass 1.10.0: bytes kept, rollback byte-identical, bundled copy warned + vex refuses (2026-12-11) | pass 1.10.0 (same, 2026-12-11) | pass 1.10.0, bundled copy patched too (2026-12-11) |
| Stale rule vs a sibling vlt project's lock below `--cwd` (#2632), also below a workspace root | n/a | n/a | pass 1.10.1: root lock pins 1.3.0 → `package_not_installed`, `--prune` keeps; root moved to 1.1.0 → `patch_stale` (2026-12-17); sibling apps lock v0 (rc.5) and v1 (1.10.1) on `585a105`: not-installed sibling → exit 1 not found (no false stale), sibling relocked to 1.2.0 → stale + `--prune` (2026-12-21) |
| Legacy `.socket/blob/` folder (cead598 / #2594) | n/a | untested | pass 1.10.0: `apply --offline` reads it with the warning, `repair --offline` copies, warning gone (2026-12-09) |
| Agent permissions-only patch (#2433 `mode`) | n/a | n/a | moot on vlt: vlt extracts every file 0644 under umask 022; CoW keeps the cache link intact (2026-12-03) |
| Real-vlt capstones (all five suites, leg checker) | pass 1.10.1 (+ `STORE_LINKER=hardlink`), 1.0.10, rc.5, 0.0.0-20 on `a71ed5c` (2026-12-17); 1.4.0, 1.7.0, 1.10.1 `STORE_LINKER=copy` / `unpack` on `585a105` (97 ran / 8 skip, 2026-12-21) | pass (same) | pass (same) |
| Optional dependency, then plain `vlt install` | hosted: plain install keeps the pristine optional copy, as warned; `vlt ci` remedy pass 1.3.8 / 1.10.0 (2026-12-15); rollback keeps the patched optional copy, as warned (1.10.1, 2026-12-21) | pass 1.3.8 / 1.10.0: plain install relinks, text matches (#2777 fixed, 2026-12-15) | n/a |
| `VLT_STORE_LINKER` hardlink / auto / copy / unpack, shared cache | pass 1.10.0 hardlink (12-13) | pass 1.10.0 hardlink (12-13) | pass 1.10.1: CoW breaks the hardlink, cache + other projects pristine (2026-12-17) |
| `get` (uuid / purl / name), `remove <purl>` | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) |
| Odd npm names (`x.y_z`, `pad~x`, legacy `pad!x`) | pass; `pad!x` refused as not a plain name (deliberate) (2026-12-13) | pass 1.10.0 (2026-12-13) | pass 1.10.0 (2026-12-13) |
| Same name@version also from `file:` dir / tarball / git in a member | warned + vex withholds (correct), but `vex` / `scan --vex` say `not_applied` / `stale_install` with a reinstall remedy: #2946 (still on `585a105` / 1.10.1, 2026-12-19); agent remedy works for the tarball shape | refused `vendor_lock_entry_unsupported` (documented) | tarball copy patched; `file:` dir refused (#634, intended) |
| Credential in a vlt lock key (#2947): member dep from `http://user:pw@…tgz?token=…`, lock v1 (1.10.1) and v0 (rc.5) | pass on `585a105`: scan plain / `--verbose` / `--json`, vex, `scan --vex`, rollback all redact (2026-12-19) | pass: `vendor_lock_entry_unsupported` refusal redacted (2026-12-19) | untested (mock has no blob route) |
| Stray member `vlt-lock.json` (vlt ignores it), bare scan from the root in a git checkout | fail #3069: exit 1, remedy loops (1.10.1 / 1.4.0 / 1.0.10; also v5.1.0 / v5.2.0, 2026-12-23) | fail #3069 (same) | pass, exit 0 |
| `--cwd` through a symlink: to the root (full common path) / to a member with a stray lock | pass 1.10.1 / refused correctly (2026-12-23) | pass / refused correctly (2026-12-23) | untested |
| macOS / Windows | untested (probes off) | untested | untested |

## Backlog

1. #3069 / #2946 / #2323 / #2374 / #2535 / #2701 once fixed: re-verify (#3069: also `--json`'s `projects_not_scanned` hint, and a `pnpm-workspace.yaml` member on vlt ≥ 1.4). For #2323, also `vendor --revert` and a mixed hosted + vendored project. For #2535, also a second vendored run killed, and the `--json` envelopes. For #2701, also `remove` from the member.
2. Hosted workspace + rotated grant from a member's agent record (#2701 shape) once #2701 is fixed.
3. Capstones on vlt 1.2.0 and on a new vlt release when one ships (1.4.0 / 1.7.0 / copy / unpack passed 2026-12-21).
3a. #2947 redaction for a git dep with credentials (needs a git HTTP server) and in agent mode. Re-triage #2701 / #2535 / #2946 next once main moves (#2323 / #2374 re-checked 2026-12-21).
4. `repair` from a member with an alias dependency (needs a mock that serves diff archives).
5. #2632: a workspace member's own `vlt-lock.json` vs the root lock (lock v0 sibling rule passed 2026-12-21).
6. #862 once `patch/rollback.rs` changes (rebuild the `ADD=1` / `EMPTYDIR=1` mock).
7. Two peer contexts for one target: retry on 1.2.0 or a newer vlt (1.9 / 1.10 collapse them).
8. git and remote-tarball (`remote~`) sources beside a hosted pin: same check as #2946, plus the credential redaction of #2678.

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
