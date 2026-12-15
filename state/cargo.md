[agent] Progress ledger for the scheduled Cargo bug-hunt routine (label pm:cargo).

Last run: 2026-12-15 (run 23), main `47afb28`, latest release v5.2.0, cargo 1.93.1 (MSRV toolchain) and 1.97.0 (newest stable here); 1.56 last used 2026-12-13. Per-run detail is in `entries/cargo/`; known non-bugs are in `known-non-bugs/cargo.md`.

## Coverage matrix

Linux only (the probe workflows are off). Cells dated before 2026-11-11, or undated, count as untested for the release. "suites" means the repo's cargo e2e suites (`mode_migration_cargo`, `e2e_redirect_cargo_shapes`, `e2e_vendor_cargo_build`, `e2e_redirect_cargo_build`, `e2e_safety_cargo_build`, `e2e_cargo`, `in_process_cargo_apply`) run with a real cargo build. Patch data comes from the wiremock / `prebuilt_common` harnesses; patches-api is blocked in the sandbox.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common path (scan/apply/vendor/redirect → `--locked` build → vex → undo) | pass, by hand with a real cargo home 1.93.1 (apply, `--check`, vex, rollback, remove, repair, idempotent re-run) (2026-12-11) | pass, suites on main `47afb28` 1.93.1, 1.97.0 v1+v4 (2026-12-15); 1.74.1 v3 (2026-12-10) | pass, suites on main `47afb28` 1.93.1, 1.97.0 v1+v4 (2026-12-15); 1.74.1 v3 (2026-12-10); `rollback` instead of `remove` byte-exact over all 15 shapes 1.93.1 (2026-12-14) |
| Mode switches (agent↔vendored↔hosted) and undo | `scan --mode vendored` or `get --mode vendored` takeover then rollback/remove/revert, also with two index dirs: pass 1.93.1, 1.97.0 (2026-12-15; #2658 fixed); standalone `vendor` then rollback: pass (2026-12-10) | vendored→hosted takeovers: pass, suites (2026-12-10) | hosted→vendored: pass, suites (2026-12-10) |
| Refusals and remedies (direct vs transitive, `[patch]` overrides, old cargo) | n/a | pass (suites) | transitive-only remedy text: #2659 fixed (closed 2026-12-14); other refusals: pass (suites) |
| Shared registry cache (#336, #339, #1278 family) | #336 path via `scan --mode vendored`: pass (2026-12-15); two index dirs 1.84.1 + 1.93.1 (#339): pass; HOME unset (#1135): pass (2026-12-11); #1278 keep message untested | n/a | n/a |
| Workspaces / member cwd / globs | pass, member-dir `.socket` + custom vendor dir with space and unicode (#338) (2026-12-11) | pass (suites) | pass (suites) |
| CRLF / BOM / unicode / spaces | spaces + unicode: pass (2026-12-11); BOM / CRLF / BOM+CRLF `Cargo.lock` (v1, v4) lock scoping: pass (2026-12-13) | CRLF + BOM (`Cargo.toml` and `Cargo.lock`): pass 1.93.1 (2026-12-12); lock BOM dropped, cosmetic, not filed (see known non-bugs) | BOM + CRLF and BOM + LF `Cargo.toml` and `Cargo.lock`: scan, fresh `--locked` fetch/build, vex, byte-exact `remove`: pass 1.93.1, 1.97.0 lock v1–v4 (2026-12-13) |
| Lock v1–v4, old toolchains (1.41–1.84) | lock v1 by hand: pass; 1.84.1 index dir: pass (2026-12-11) | suites lock v1 + v2 on 1.93.1 (2026-12-11) and 1.97.0 (2026-12-12): pass; 1.74.1 v3: pass; `e2e_vendor_cargo_build` on 1.56 lock v1: pass, lock v2: pass (harness artifacts only, 2026-12-13) | suites lock v1 + v2 on 1.93.1 (2026-12-11) and 1.97.0 (2026-12-12): pass; 1.74.1 v3: pass (harness artifact only) |
| Registry mirror (`replace-with` sparse) / `local-registry` | pass both, apply/build/vex/rollback 1.93.1 (2026-12-14) | pass both, vendor suite with the config injected 1.93.1 (2026-12-14) | mirror: pass, scan/fresh fetch/vex/remove/rollback 1.93.1 (2026-12-14); `local-registry` refused by design |
| `cargo vendor` source replacement / `--versioned-dirs` | pass: `.cargo/config.toml`, legacy `.cargo/config`, `$CARGO_HOME/config.toml` (absolute and relative `directory`), `--versioned-dirs`, two versions of one crate (2026-12-11) | undo after a later `cargo vendor`: the `cargo_vendor_source_missing` advisory fires on revert/rollback/remove and its `cargo vendor` remedy works, 1.93.1 (2026-12-15) | refused `redirect_cargo_directory_source`, files untouched, `--frozen` still builds: real `cargo vendor` with project / legacy / `$CARGO_HOME` / split-across-layers config, 1.93.1 + 1.97.0 (2026-12-13) |
| Global `-g` (scan / apply / rollback / vex) | apply/dry-run/vex/rollback/remove, two index dirs, `--global-prefix` with space+unicode, `SOCKET_GLOBAL=1`: pass 1.93.1 (2026-12-14); `scan -g` needs the API (untested since v5.1) | refused by design | refused by design |
| `--offline` / `--frozen` / cold or pruned cache | cold cache: apply exits 1 with the `cargo fetch` remedy, which works; `--locked --offline` builds: pass (2026-12-11) | pass (suites, fresh checkout `--locked --offline`) | fresh home `fetch --locked` + `build --locked --offline`: pass (suites, 2026-12-14); `--frozen` cold cache untested |
| Bazel rules_rust hub | #2481 open (the Bazel routine's; Bazel not installed here) | n/a | n/a |

## Backlog

1. #2668 dry-run re-test: check the `[would-refuse]` rows against the wet run for a workspace member dir, a git-sourced lock entry, and an in-tree `cargo vendor` copy. The remaining gap is a live hosted pin for another version of the same crate. (Hosted pin plus a user `[patch]` entry was consistent on 2026-12-15.)
2. #2814 hosted registry config: test, with real cargo, a project `.cargo/config.toml` that already holds `[registries]` for a private registry (token / `credential-provider`), an inline `registries = {…}` table, and CRLF. Check `redirect_cargo_config_conflict` only fires when the config truly can't take the entry, and that the user's settings survive remove/rollback byte for byte.
3. Agent `scan --sync` after a version bump (#1278 keep message). Needs a `--proxy-url` stand-in for the API; the same stand-in unblocks `scan -g` report-only and `scan -g --mode agent`.
4. Friction candidate (not filed 2026-12-14): `--global-prefix $CARGO_HOME` or `$CARGO_HOME/registry/src` finds nothing; only `registry/src/<index-dir>` works. The miss prints project-only remedies (`apply.rs:6585`). File only if a doc defines `--global-prefix` for Cargo, or a sibling ecosystem's fix sets the precedent (Deno #444 accepts the cache root).
5. Hosted `--frozen` with a cold cache; hosted with a mirror on 1.97.0 lock v1–v4.
6. `cargo_vendor_source_unverified`: a directory source outside the checkout (`$CARGO_HOME/config.toml` with an absolute `directory`). Check the advisory text and the exit code.
7. Hosted pin vs `cargo publish`: proposal #2666 (`agent:needs-human`); #2667 documented the limitation. Comment only on its open questions.
8. #2510 / #2507 / #2768 / #2822 / #2823 (open, not bughunt): don't re-file; look only for adjacent cases.
9. Owner rulings, don't re-file:
   - #2577 (no `Cargo.lock`): PR #2833 is still open. Once it merges, test lockless shapes on main: a workspace root, a broken `Cargo.toml`, an existing hosted pin, an already vendored crate.
   - #2541: #2832 merged (`cargo_vendored_lints_uncapped` note).

## Known non-bugs

Full list: `known-non-bugs/cargo.md` (search it with `git grep`). The entries most likely to be re-filed:
- patches-api.socket.dev is blocked (403). Use the wiremock / `prebuilt_common` harnesses, or `--proxy-url` stand-ins that also answer `/patch/by-package/<purl>`.
- An "unpatched" build right after apply/rollback is usually cargo's rlib cache. `cargo clean -p <crate>` before judging.
- The sandbox CLI can't reach index.crates.io. Hosted `remove`/`rollback` need `SOCKET_CRATES_INDEX` pointed at a local mirror.
- Run oracle builds from inside the checkout (`--manifest-path` from elsewhere ignores `.cargo/config*`).
- Dotted-key and single-quoted hosted spellings: older notes call them loud refusals, but #1020 / the shapes suite now pins them. Re-check before filing.
- `vendor -g`, `scan -g --mode hosted`, `vex -g` without `--product`: exit 2 by design.
- A `[[patch.unused]]` left after a revert or prune is cosmetic; `--locked` builds.
- Old-cargo harness artifacts (1.56, 1.74): an empty registry skeleton in an offline fresh home, the `const` assert oracle (needs 1.57+), pkgid spellings, the leg that expects a v4 baseline; and the harness lock parser misses a BOM right before `[[package]]`.
- The standalone `vendor` keeps the manifest record. Only `scan`/`get --mode vendored` migrate it to the ledger.
- `scan --sync` with a 0-package crawl skips GC (`PRUNE_SKIPPED_EMPTY`).
- Vendored `vendor`/`--revert` drops a `Cargo.lock` BOM: cosmetic, and cargo drops it itself on any lock rewrite. Not filed (2026-12-12).
- Injecting a `.cargo/config.toml` into `e2e_vendor_cargo_build` breaks three tests for harness reasons only (the no-config asserts, the manifestless reverted build, the cargo-vendor-dir test appending a duplicate `[source.crates-io]`).
