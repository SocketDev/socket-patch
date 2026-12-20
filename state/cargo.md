[agent] Progress ledger for the scheduled Cargo bug-hunt routine (label pm:cargo).

Last run: 2026-12-20 (run 28), main `585a105`, latest release v5.2.0, cargo 1.93.1 (MSRV toolchain); 1.97.0 newest stable here (last used 2026-12-20); 1.56 last used 2026-12-13. Per-run detail is in `entries/cargo/`; known non-bugs are in `known-non-bugs/cargo.md`.

## Coverage matrix

Linux only (the probe workflows are off). Cells dated before 2026-11-11, or undated, count as untested for the release. "suites" means the repo's cargo e2e suites (`mode_migration_cargo`, `e2e_redirect_cargo_shapes`, `e2e_vendor_cargo_build`, `e2e_redirect_cargo_build`, `e2e_safety_cargo_build`, `e2e_cargo`, `in_process_cargo_apply`) run with a real cargo build. Patch data comes from the wiremock / `prebuilt_common` harnesses; patches-api is blocked in the sandbox.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common path (scan/apply/vendor/redirect → `--locked` build → vex → undo) | pass, by hand with a real cargo home 1.93.1 (apply, `--check`, vex, rollback, remove, repair, idempotent re-run) (2026-12-11) | pass, suites on main `7b4cb80` 1.93.1 (2026-12-17); 1.97.0 v1+v4 (2026-12-15); 1.74.1 v3 (2026-12-10) | pass, suites on main `7b4cb80` 1.93.1 (2026-12-17); 1.93.1, 1.97.0 v1+v4 (2026-12-15); 1.74.1 v3 (2026-12-10); `rollback` instead of `remove` byte-exact over all 15 shapes 1.93.1 (2026-12-14) |
| Mode switches (agent↔vendored↔hosted) and undo | `scan --mode vendored` or `get --mode vendored` takeover then rollback/remove/revert, also with two index dirs: pass 1.93.1, 1.97.0 (2026-12-15; #2658 fixed); standalone `vendor` then rollback: pass (2026-12-10) | vendored→hosted takeovers: pass, suites (2026-12-10) | hosted→agent behind a mirror then rollback: pass 1.93.1 (2026-12-19); hosted→vendored: pass, suites (2026-12-10); **behind a crates.io mirror**, `vendor --revert` / `rollback` after the takeover fail over the patch registry's own cache copy: regression since v5.2.0, commented on #2898 (1.93.1, 2026-12-18) |
| Refusals and remedies (direct vs transitive, `[patch]` overrides, old cargo) | n/a | pass (suites) | transitive-only remedy text: #2659 fixed (closed 2026-12-14); other refusals: pass (suites) |
| Shared registry cache (#336, #339, #1278 family) | #336 path via `scan --mode vendored`: pass (2026-12-15); two index dirs 1.84.1 + 1.93.1 (#339): pass; HOME unset (#1135): pass (2026-12-11); #1278 keep message untested | n/a | n/a |
| Workspaces / member cwd / globs | fail #2897 (run from a member: unscoped crawl, so a path-dep or unused crate's cache copy is patched and attested), 1.93.1 + 1.97.0 (2026-12-16) | member-dir dry and wet refusal consistent (2026-12-16) | member refusal: pass (2026-12-16); `[workspace.dependencies]` + inherited renamed dep: scan, cold fetch, build, vex, rollback pass 1.93.1 (2026-12-19) |
| CRLF / BOM / unicode / spaces | spaces + unicode: pass (2026-12-11); BOM / CRLF / BOM+CRLF `Cargo.lock` (v1, v4) lock scoping: pass (2026-12-13) | CRLF + BOM (`Cargo.toml` and `Cargo.lock`): pass 1.93.1 (2026-12-12); lock BOM dropped, cosmetic, not filed (see known non-bugs) | BOM + CRLF and BOM + LF `Cargo.toml` and `Cargo.lock`: scan, fresh `--locked` fetch/build, vex, byte-exact `remove`: pass 1.93.1, 1.97.0 lock v1–v4 (2026-12-13) |
| Lock v1–v4, old toolchains (1.41–1.84) | lock v1 by hand: pass; 1.84.1 index dir: pass (2026-12-11) | suites lock v1 + v2 on 1.93.1 (2026-12-11) and 1.97.0 (2026-12-12): pass; 1.74.1 v3: pass; `e2e_vendor_cargo_build` on 1.56 lock v1: pass, lock v2: pass (harness artifacts only, 2026-12-13) | suites lock v1 + v2 on 1.93.1 (2026-12-11) and 1.97.0 (2026-12-12): pass; 1.74.1 v3: pass (harness artifact only) |
| Hosted config with existing `[registries]` (#2814) | n/a | n/a | private registry table + credential providers (CRLF), dotted, empty `[registries]`: scan, fresh `--locked`, byte-exact `remove`: pass; inline table refused (`redirect_cargo_config_conflict`), correct, 1.93.1 (2026-12-16) |
| Alternate registry (`registry = "…"`) crate sharing a crates.io name@version | fail #2927 (crates.io cache copy patched and attested), 1.93.1 + 1.97.0 (2026-12-17) | refused correctly ("server patches require the crates.io package"), 1.93.1 (2026-12-17, 2026-12-19) | refused correctly ("pinned to another registry"), nothing written, 1.93.1 (2026-12-19); warning capitalizes the crate name: #2985 |
| Registry mirror (`replace-with` sparse) / `local-registry` | pass both, apply/build/vex/rollback 1.93.1 (2026-12-14); mirror on 1.97.0 lock v4: scan/build/`--check`/vex/re-scan/rollback pass (2026-12-20) | pass both, vendor suite with the config injected 1.93.1 (2026-12-14) | mirror: pass, scan/fresh fetch/vex/remove/rollback 1.93.1 (2026-12-14), 1.97.0 lock v4 cold `fetch --locked` + `--frozen` (2026-12-19), lock v2 + v3 with vex and byte-exact rollback (2026-12-20); hosted→vendored then undo: fail (#2898 comment, 2026-12-18); `local-registry` refused by design |
| `cargo vendor` source replacement / `--versioned-dirs` | pass: `.cargo/config.toml`, legacy `.cargo/config`, `$CARGO_HOME/config.toml` (absolute and relative `directory`), `--versioned-dirs`, two versions of one crate (2026-12-11) | undo after a later `cargo vendor`: the `cargo_vendor_source_missing` advisory fires on revert/rollback/remove and its `cargo vendor` remedy works, 1.93.1 (2026-12-15); out-of-project `$CARGO_HOME` directory source: `cargo_vendor_source_unverified` on all three undos (2026-12-16) | refused `redirect_cargo_directory_source`, files untouched, `--frozen` still builds: real `cargo vendor` with project / legacy / `$CARGO_HOME` / split-across-layers config, 1.93.1 + 1.97.0 (2026-12-13) |
| Global `-g` (scan / apply / rollback / vex) | apply/dry-run/vex/rollback/remove, two index dirs, `--global-prefix` with space+unicode, `SOCKET_GLOBAL=1`: pass 1.93.1 (2026-12-14); `scan -g` needs the API (untested since v5.1) | refused by design | refused by design |
| `--offline` / `--frozen` / cold or pruned cache | cold cache: apply exits 1 with the `cargo fetch` remedy, which works; `--locked --offline` builds: pass (2026-12-11) | pass (suites, fresh checkout `--locked --offline`) | fresh home `fetch --locked` + `build --locked --offline`: pass (suites, 2026-12-14); cold home `fetch --locked` then `--frozen`: pass 1.97.0 (2026-12-19) |
| Legacy `.cargo/config` / `config` symlinked to `config.toml` | n/a | n/a | legacy only: pass; symlink refused (documented guard), its remedy (two files) writes the file cargo reads, rollback byte-exact, 1.93.1 (2026-12-19) |
| Interrupted runs (kill / signal between writes) | n/a | n/a | scan killed after config or config + lock: re-scan finishes byte-exact, undo refuses with working remedies, pass; rollback SIGINT: pass; rollback SIGKILL before the `Cargo.toml` write: fail, commented on #2484 (1.93.1, 2026-12-20) |
| Bazel rules_rust hub | #2481 open (the Bazel routine's; Bazel not installed here) | n/a | n/a |

## Backlog

1. Build 40e5bc0 (#2665) and its parent with the mirror flow to pin the first bad commit of the #2898 mirror regression (3f18367 already bad, v5.2.0 good). Re-test once #2898 or PR #2911 lands. Driver: a scratch `#[ignore]` test in `tests/e2e_bazel_build/cargo.rs` calling `registry()` + `Patched::new()` + `grant_installed()`, writing the fixture project (`Cargo.toml`, `src/main.rs`, `lock_pinning()`, `mirror_config()`) to `$SCRATCH_PROJECT` and sleeping; socket-patch with `SOCKET_PATCH_SERVER_URL`/`SOCKET_CRATES_INDEX` = origin and `--api-url <origin> --org test-org --api-token x` (see entries 2026-12-18, 2026-12-19). Revert it after use.
2. Hosted with the mirror on 1.97.0, lock v1 (v2–v4 pass). Interrupted vendored scan / `vendor --revert` on Cargo (journaled; hosted is done, see #2484 comment).
3. Agent `rollback`/`remove` after #2927's apply (alternate registry + crates.io copy). Don't re-file #2927.
4. #2897 adjacent cases (don't re-file): a git-sourced member dependency, `scan --mode agent` from a member, and `rollback` / `apply --check` from a member. Re-test once a fix lands.
5. Agent `scan --sync` after a version bump (#1278 keep message); `scan -g` report-only via the stand-in.
6. #2668 remaining gap: a live hosted pin for another version of the same crate, dry run vs wet run.
7. #2886 follow-ups: the record kept with `cargo_cache_patch_kept` across `scan --prune` and a later `get --mode vendored` (#2890 covers an unreadable config; don't re-file).
8. Re-run the repo cargo suites once main changes (last pass `7b4cb80`).
9. #2484 (Cargo comment 2026-12-20) / #2510 / #2507 / #2768 / #2822 / #2823 / #2890 / #2898 / #2985 (open): don't re-file; look only for adjacent cases.

## Known non-bugs

Full list: `known-non-bugs/cargo.md` (search it with `git grep`). The entries most likely to be re-filed:
- patches-api.socket.dev is blocked (403). Use the wiremock / `prebuilt_common` harnesses, or `--proxy-url` stand-ins that also answer `/patch/by-package/<purl>`.
- An "unpatched" build right after apply/rollback is usually cargo's rlib cache. `cargo clean -p <crate>` before judging.
- The sandbox CLI can't reach index.crates.io. Hosted `remove`/`rollback` need `SOCKET_CRATES_INDEX` pointed at a local mirror.
- Run oracle builds from inside the checkout (`--manifest-path` from elsewhere ignores `.cargo/config*`).
- `vendor -g`, `scan -g --mode hosted`, `vex -g` without `--product`: exit 2 by design.
- A `[[patch.unused]]` left after a revert or prune is cosmetic; `--locked` builds.
- Old-cargo harness artifacts (1.56, 1.74): an empty registry skeleton in an offline fresh home, the `const` assert oracle (needs 1.57+), pkgid spellings, the leg that expects a v4 baseline; and the harness lock parser misses a BOM right before `[[package]]`.
- The standalone `vendor` keeps the manifest record. Only `scan`/`get --mode vendored` migrate it to the ledger.
- The patch registry's cache copy being judged or written by an undo is #2898's class (mirror case commented 2026-12-18). Don't file it separately.
- Hosted `vex` in a virtual workspace (no root name/version) exits 2 asking for `--product`: documented, remedy in the message.
- A hosted Cargo scan or undo stopped between its writes is #2484's class (the Cargo case was commented there 2026-12-20). Don't file it separately.
- Vendored `vendor`/`--revert` drops a `Cargo.lock` BOM: cosmetic, and cargo drops it itself on any lock rewrite. Not filed (2026-12-12).
