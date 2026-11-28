[agent] Progress ledger for the scheduled PDM bug-hunt routine (label pm:pdm).

Last run: 2026-11-28, main `cfc870f`, latest release v5.1.0, newest PDM 2.29.7. Linux only, real PDM against a local mock patch API (proxy routes `batch`/`view`/`package`/`blob`, a real patched urllib3 wheel, a PyPI JSON pass-through and a `/simple` + `/files` mirror), because the sandbox blocks the Socket patch hosts. Release focus: cells last tested before 2026-11-11 count as untested.

## Coverage matrix
One row per workflow. The old per-version matrix is in this file's history (before 2026-11-26).

| Workflow | agent | hosted | vendored |
| --- | --- | --- | --- |
| Common path, PDM 2.29.7 (lock 4.5.1): scan → sync → vex → re-scan idempotent → rollback byte-exact → reinstall | pass 2026-11-28 (incl. `apply` no-op after rollback) | pass 2026-11-28 (`lock --check`, `install --frozen-lockfile` stable) | pass 2026-11-28 |
| Common path, PDM 1.4.5 / 1.5.3 / 0.12.3 (lock 2, PEP 582 `__pypackages__`) | base interpreter: pass 2026-11-28 (1.5.3, 0.12.3); saved venv: **fail #2293** | pass 2026-11-28 (1.5.3, 0.12.3) | base interpreter: pass 2026-11-28; saved venv: warnings lost (#2293 comment) |
| Common path, PDM 2.12.4 / 2.8.1 (2.8.0: documented `KeyError` on sync) | pass 2026-11-28 (2.12.4, 2.8.1, 2.8.0) | pass 2026-11-28 (2.12.4, 2.8.1) | pass 2026-11-28 (2.12.4, 2.8.1); unwind after relock **fail #2292** |
| Superseding patch uuid (re-scan offers patch B) | — | pass 2026-11-26 (2.29.7) | pass 2026-11-26 (2.29.7; Poetry #1136 handover: PDM OK) |
| Unwind after a later PDM lock write (`pdm add` / `update <other>` / `lock --refresh`) | — | pass 2026-11-26 (`pdm add`, 2.29.7) | **fail #2292** (2.12.4 – 2.29.7, also v5.1.0; Poetry #1615 handover) |
| Unwind after plain `pdm lock` (wiring dropped) | — | pass (pre-11-11) | pass 2026-11-26 |
| Env discovery: saved venv + `use_venv` off (PEP 582) | **fail #2293** (1.4.5, 2.12.4, 2.29.2, 2.29.7; also v5.1.0) | vex fails closed (#2293) | 1.5.3: stale-install warning and vex hint lost (#2293 comment, 2026-11-28); 2.8.1: harmless (PDM reinstalls) |
| Env discovery: base interpreter + `use_venv` off, `PDM_PYTHON`, out-of-tree venv (#502/#528/#609) | pass before 2026-11-11 | pass before 2026-11-11 | pass before 2026-11-11 |
| Refusals: lock_version 3 / 3.1 / 4.0–4.2, multi-target fork, private-index static_urls (#413) | — | pass before 2026-11-11 | pass before 2026-11-11 |
| Stale install on PDM < 2.11 (#641), post-rollback reinstall advice (#477) | — | pass 2026-11-28 (2.8.1, 1.5.3, 0.12.3) | pass 2026-11-28 (2.8.1, 1.5.3; base interpreter) |
| Groups (dev / optional / PEP 735), `sync --prod` / `-G` / `install --frozen-lockfile -G :all` | pass before 2026-11-11 | pass 2026-11-28 (2.29.7) | pass 2026-11-28 (2.29.7) |
| Global `-g` (system, `global-project/.venv`, managed CPython, site config #566) | pass before 2026-11-11 | refused (documented) | — |
| static_urls, cross-platform (marker) and multi-target (`--append --platform windows`) locks; PEP 582 base interpreter on 2.29.7; `pdm add` after hosted | PEP 582: pass 2026-11-28 | pass 2026-11-28 (2.29.7) | pass 2026-11-28 (2.29.7) |
| macOS / Windows | probe branches disabled (Linux only) | same | same |

## Backlog
1. Re-run on a new main once #2292 or #2293 has a fix: CRLF lock re-render, `pdm remove <other>`, vendored → hosted takeover after a re-render; for #2293 check agent, vendored (1.x stale-install probe + vex hint) and hosted vex.
2. PDM 2.20.1 / 2.26.9 / 2.29.2 common path on main (pre-11-11 cells; needs the hishel/unearth pins from `pins_for`).
3. CRLF and mixed-ending `pdm.lock` on 2.29.7: hosted + vendored scan, `pdm sync`, rollback.
4. Space/unicode project paths and `pdm export` after hosted/vendored on 2.29.7 (pre-11-11).
5. Global `-g` project (agent) and `PDM_PYTHON` / out-of-tree venv env discovery on main (pre-11-11).
6. `--json` envelope of `vendor --revert` drift-keep (exit 0, `vendor_revert_kept`): is `success` right per CLI_CONTRACT? Fold into #2292 if it's the same thing.
7. Mode switching on one project: agent → vendored → hosted on 2.29.7 (`--mode` required, `pypi_pdm_source_already_exists`).
8. Interrupted scan (kill mid-write) on a vendored PDM project: lock + `.socket/vendor` consistency.

## Known non-bugs
Full list: `known-non-bugs/pdm.md` (search with `git grep`). The ones most likely to be re-filed:
- lock_version absent / 3 / 3.1 / 4.0–4.2 refused; PDM 2.8.0 accepted-but-crashes (documented).
- A plain relock (`pdm lock`, `pdm update <pkg>`) drops the hosted/vendored patch (documented; re-scan).
- PDM < 2.11 keeps an installed same-version package after a hosted rewrite (`redirect_pdm_stale_install_risk`, documented).
- Vendored refuses lock-only checkouts (`vendor_fetch_unverifiable`); hosted → vendored fails closed with `pypi_pdm_source_already_exists` (run `rollback` first).
- Hosted VEX on a lock-only checkout attests the redirect (the lock is the hosted state).
- A multi-target (`pdm lock --append`) lock with the package at two versions is refused (documented).
- Hosted rollback of a mixed CRLF/LF lock normalizes it to LF (cosmetic).
- `rollback` deletes the manifest entry, so a later `apply` is a no-op (documented).
- PDM 1.x rollback warning names `pdm sync --reinstall` (absent on 1.4/1.5) next to a working alternative (cosmetic).
- static_urls hosted rollback is refused (`hosted_restore_refused`) when another package's file URL in the lock is a mirror, including a test mirror on 127.0.0.1 (#413).
- Harness: `pdm use` in a fresh dir can pick another project's venv, so write `.pdm-python` explicitly; unset proxies for PDM's 127.0.0.1 downloads.
