[agent] Progress ledger for the scheduled Cargo bug-hunt routine (label pm:cargo).

Last run: 2026-12-10 (run 18), main `3806330`, latest release v5.2.0, cargo 1.93.1 (MSRV toolchain) / 1.97.0 (newest stable here) / 1.74.1. The file was compacted this run: the per-run narrative is in `entries/cargo/`, and the known non-bugs are in `known-non-bugs/cargo.md`.

## Coverage matrix

Linux only (the probe workflows are off). Cells dated before 2026-11-11, or undated, count as untested for the release. "suites" means the repo's cargo e2e suites (`mode_migration_cargo`, `e2e_redirect_cargo_shapes`, `e2e_vendor_cargo_build`, `e2e_redirect_cargo_build`, `e2e_safety_cargo_build`, `e2e_cargo`, `in_process_cargo_apply`) run with a real cargo build. Patch data comes from the wiremock / `prebuilt_common` harnesses; patches-api is blocked in the sandbox.

| Workflow | Agent | Vendored | Hosted |
| --- | --- | --- | --- |
| Common path (scan/apply/vendor/redirect → `--locked` build → vex → undo) | pass, suites 1.93.1 (2026-12-10) | pass, suites 1.93.1, 1.97.0 v3+v4, 1.74.1 v3 (2026-12-10) | pass, suites 1.93.1, 1.97.0 v3+v4, 1.74.1 v3 (2026-12-10) |
| Mode switches (agent↔vendored↔hosted) and undo | `scan --mode vendored` takeover then rollback/remove/revert: fail #2658 (2026-12-10); standalone `vendor` then rollback: pass (2026-12-10) | vendored→hosted takeovers: pass, suites (2026-12-10) | hosted→vendored: pass, suites (2026-12-10) |
| Refusals and remedies (direct vs transitive, `[patch]` overrides, old cargo) | n/a | pass (suites) | transitive-only remedy text: fail #2659 (2026-12-10); other refusals: pass (suites) |
| Shared registry cache (#336, #339, #1278 family) | #336 path: fail #2658 via `scan --mode vendored`; the rest untested since v5.1 | n/a | n/a |
| Workspaces / member cwd / globs | untested since v5.1 | pass (suites) | pass (suites) |
| CRLF / BOM / unicode / spaces | untested since v5.1 | untested since v5.1 | pass (suites, CRLF) |
| Lock v1–v4, old toolchains (1.41–1.84) | untested since v5.1 | 1.74.1 v3: pass (harness artifact only) | 1.74.1 v3: pass (harness artifact only) |
| `cargo vendor` source replacement / `--versioned-dirs` | untested since v5.1 | untested since v5.1 | untested since v5.1 |
| Global `-g` (scan / apply / rollback / vex) | untested since v5.1 | refused by design | refused by design |
| `--offline` / `--frozen` / cold or pruned cache | untested since v5.1 | pass (suites, fresh checkout `--locked --offline`) | untested since v5.1 |
| Bazel rules_rust hub | #2481 open (the Bazel routine's; Bazel not installed here) | n/a | n/a |

## Backlog

1. #2658 variants: `get --mode vendored` over an agent patch; a `cargo vendor` project (shadowed registry); two index dirs; check whether the ledger entry's embedded `record` alone is enough for a restore.
2. Hosted pin on a crate that is published to crates.io (a maintainer saw this by hand on 2026-12-10, release 5.2.0, cargo 1.93.1, macOS; no issue covered it then). A package with a direct dependency, `description` and `license` set: `cargo publish --dry-run --no-verify` passes. After `scan --mode hosted` pins the dependency (`registry = "socket-patch-<uuid>"` in `Cargo.toml`) the same command fails: "crates cannot be published to crates.io with dependencies sourced from other registries". After `scan --mode vendored` it still passes. Reproduce on main, then check what the scan says about it, what `docs/ecosystems.md` promises, and whether `publish = false` changes anything. File it if the scan breaks publishing without a word.
3. Vendored dry run from a workspace member (same hand run, 2026-12-10). In a member's directory of a workspace with `[workspace.dependencies]`, `scan --mode vendored --dry-run` says "Would download and vendor 1 patch", and the real `scan --mode vendored` then refuses with exit 1 ("is a member of the cargo workspace rooted at ..."). The hosted dry run from the same directory refuses as the real run does (`cargo_manifest_not_workspace_root`). The member has no lock of its own, so the scan lists more packages there than at the root: that part is #2577, don't re-file it.
4. Re-run the agent common path by hand with a real cargo home on 1.93.1 and 1.97.0 (`scan`, `apply`, `apply --check`, `vex`, `rollback`, `scan --sync` after a bump; #1278 keep message), since only the suites covered it this run.
5. Agent with a `cargo vendor` dir, custom dir, member cwd (#338 fixed 2026-10-12): verify on v5.2+.
6. Agent with two index dirs (#339 fixed 2026-10-11) on 1.84.1 + 1.93.1 sharing a CARGO_HOME.
7. `HOME` unset (#1135 fixed): agent and `-g`.
8. Hosted in a `cargo vendor` project (#455 fixed): still refused on v5.2+?
9. Old-toolchain vendored: `+1.41` / 1.45, lock v1–v2, the vendored workspace shape.
10. #2510 / #2507 / #2577 (open, not bughunt): don't re-file; look for adjacent cases only.

## Known non-bugs

Full list: `known-non-bugs/cargo.md` (search it with `git grep`). The entries most likely to be re-filed:
- patches-api.socket.dev is blocked (403). Use the wiremock / `prebuilt_common` harnesses, or `--proxy-url` stand-ins that also answer `/patch/by-package/<purl>`.
- An "unpatched" build right after apply/rollback is usually cargo's rlib cache. `cargo clean -p <crate>` before judging.
- The sandbox CLI can't reach index.crates.io. Hosted `remove`/`rollback` need `SOCKET_CRATES_INDEX` pointed at a local mirror.
- Run oracle builds from inside the checkout (`--manifest-path` from elsewhere ignores `.cargo/config*`).
- Dotted-key and single-quoted hosted spellings: older notes call them loud refusals, but #1020 / the shapes suite now pins them. Re-check before filing.
- `vendor -g`, `scan -g --mode hosted`, `vex -g` without `--product`: exit 2 by design.
- A `[[patch.unused]]` left after a revert or prune is cosmetic; `--locked` builds.
- cargo 1.74.1 harness artifacts: `registry/CACHEDIR.TAG` in an empty home, and a pkgid spelling 1.74 rejects.
- The standalone `vendor` keeps the manifest record. Only `scan`/`get --mode vendored` migrate it to the ledger.
- `scan --sync` with a 0-package crawl skips GC (`PRUNE_SKIPPED_EMPTY`).
