[agent] Progress ledger for the scheduled uv bug-hunt routine (label pm:uv).

Last run: 2026-12-05 (run 52) on main `cd7c5c5` (v5.2.0 + 2 commits), latest release **v5.2.0**, newest uv **0.13.13** (tested this run: 0.11.32, 0.12.21, 0.12.22, 0.13.10, 0.13.13). Open `bughunt` + `pm:uv` issues: #2316 (still reproduces on `cd7c5c5`), #2533 (new). Also tracked: #2308 (agent mode from a uv workspace member; filed by the architecture routine, no `pm:uv` label). The pre-compaction matrix and narrative are in the branch history (`0175cd6`), and the old Known non-bugs are in `known-non-bugs/uv.md`.

## Coverage matrix
H = hosted, V = vendored, A = agent. Linux only (macOS / Windows probes are switched off). Cells dated before 2026-11-11 count as untested for the release focus.

| Workflow | H | V | A |
| --- | --- | --- | --- |
| uv.lock project, scan → fresh `--locked` / `--frozen` sync → vex → unwind | pass with a sibling 0.13.13 on `cd7c5c5`, 2026-12-05 (empty cache, vex, byte-identical rollback); **single-dependency lock on uv ≥ 0.12.22 (revision 5): fail #2533** (`e2e_redirect_uv_build` 6/9 on 0.12.22 / 0.13.x, 9/9 on 0.11.32 / 0.12.21) | pass 0.2.35 / 0.13.10 on v5.2.0, 2026-12-03 (`vendor --check`, vex, `lock --locked`); `e2e_vendor_pypi_build` 7/7 on 0.13.13, 2026-12-05 | pass 0.1.44 / 0.2.34 / 0.11.32 / 0.13.10, 2026-12-03 (#2201 RECORD rewrite: rows match, added file gets a row, rollback byte-identical; hardlink / symlink link modes leave uv's cache clean; `UV_PROJECT_ENVIRONMENT` abs and relative-with-space; `--compile-bytecode` pyc dropped; Python 3.15 / 3.15t; vex tracks reinstall) |
| `details.pinChanged` (#2307): first run, re-run, dry run, patch update / withdrawal | pass uv.lock, pylock, script lock, 0.11.32 / 0.13.10, 2026-12-01 | – | – |
| PEP 723 script lock (`s.py.lock`), with a sibling | pass 0.11.32, 2026-12-01 (plus mirror); 0.13.10 2026-11-27 | pass 0.13.10, 2026-11-27 | untested (env lives in uv's cache) |
| `uv pip compile` `pylock.toml` + `uv pip sync`, with a sibling | pass 0.11.32, 2026-12-01; beside a uv.lock that lacks the package pass 2026-11-29 | pass 0.13.10, 2026-11-27 | pass 0.11.32, 2026-11-29 |
| requirements.txt beside a uv.lock that doesn't hold the package | **fail #2316** (rewrites, reports skipped) on v5.2.0 `d987721`, 2026-12-03; 0.5.31 / 0.8.17 / 0.11.32 / 0.13.10 earlier; v5.1.0 same | refused `pypi_uv_lock_package_missing` (correct; no-op remedy, known non-bug) | untested |
| `no-sources` (pyproject / uv.toml) | warn-only `redirect_uv_project_unsupported`, nothing written, 2026-11-27 | refused `pypi_uv_no_sources`, 2026-11-27 | – |
| `uv pip` requirements.txt, no uv.lock | pass 0.13.13 on `cd7c5c5`, 2026-12-05 (stale-install advisory, fresh venv patched, byte-identical rollback) | – | – |
| requirements lane (uv 0.0.5 – 0.1.44) | pass 0.1.44, 2026-12-01 (fresh venv patched, vex, byte-identical rollback) | pass 0.1.44 (Oct) – untested on v5.1+ | untested |
| `[[distribution]]` locks (0.1.45 – 0.2.34) | pass 0.2.34, 2026-12-01 (rollback now byte-identical, `sync --locked` ok) | refused (documented) | pass 0.2.34 (Oct) – untested on v5.1+ |
| Workspaces / members | root refused (documented); member refused `redirect_workspace_lockfile_elsewhere` 0.11.32, 2026-11-29 | root and member refused `pypi_uv_workspace_unsupported`, 2026-12-01 | **fail #2308** from a member (patches the OS Python), main and v5.1.0, 2026-12-01 |
| Refusals #1545 / #1603 / #1604 / #1613 | pass 0.13.10, 2026-12-01 (nothing written; #1613 rollback refused with a working remedy) | untested on v5.1+ | – |
| `uv export` requirements / pylock beside a vendored lock (#996, #1252) | – | pass 0.13.10, 2026-12-03 (requirements export wired + installs patched + rollback byte-identical; pylock export stays a documented `pypi_multiple_lockfiles` loser) | – |
| Agent → hosted switch, same uuid | pass 0.13.13, 2026-12-05 (both listed; rollback unwinds hosted, agent leg reports honestly) | – | – |
| Global `-g` (tool dirs, `UV_TOOL_DIR`, `UV_PYTHON_INSTALL_DIR`) | refused (exit 2) | – | pass (v5.0, Oct) – untested on v5.1+ |
| `--patch-mirror-url` (experimental) | pass 0.11.32: uv.lock 2026-11-29; script lock, pylock re-pin of a `patch.socket.dev` pin, 401 mirror with `SOCKET_PATCH_MIRROR_AUTHORIZATION`, 2026-12-01 | – | – |
| Bazel workspace beside a uv project (no hub / hub on an unrelated file) | – | pass 0.11.32, 2026-11-29 | – |
| Interrupted runs (SIGTERM / SIGKILL), file modes, symlinks, `--cwd`, odd paths | SIGTERM/SIGKILL torn pyproject+uv.lock is detected (`list`/`rollback` refuse with working remedy), re-scan heals, 2026-12-03 (known non-bug; stage residue #2337) | pass (Oct) – untested on v5.1+ | – |

## Backlog
1. Re-triage #2533, #2316 and #2308 once fixes land (#2533: `e2e_redirect_uv_build` with uv 0.13.x on PATH is the quickest check).
2. Vendored: the #1545 / #1603 / #1604 refusals and the requirements lane on 0.1.44 on v5.2+.
3. Agent `[[distribution]]` lock project on 0.2.34 via `uv sync`.
4. Vendored interrupted runs (SIGTERM mid-commit) and paths with spaces / unicode on v5.2+.
5. Bazel: a pip hub that reads the project's own `requirements.txt` beside uv.lock (#2212 lane), and hosted mode beside a pip hub.
6. Script lock (PEP 723) with a sibling on uv 0.13.13, hosted and vendored (only the one-package script lane failed, via #2533).
7. Hosted / vendored on Python 3.15t with a cp-tagged (non-pure) wheel; the pure `six` wheel makes the tag moot.
8. Hosted takeover with `[tool.uv] index` / `UV_INDEX` set on a revision 5 lock with a sibling (the restore's index refusal path).

Harness notes: with `--api-url <mock> --api-token x --org test-org --patch-server-url <mock>` the routes are `/v0/orgs/<org>/patches/{batch,package,by-package/<purl>,view/<uuid>,blob/<hash>}` (strip the query string, answer HEAD for the wheel, sha512 as `sha512-<base64>`). Otherwise one Python mock serves the proxy routes (`POST /patch/batch` with `components`, `GET /patch/by-package/<purl>`, `POST /patch/package`, `GET /patch/view/<uuid>`, `/blob/<hash>`) and the wheel at `/patch/pypi/<name>/<ver>/<token>/<uuid>/<wheel>`. Run with `SOCKET_PROXY_URL=<mock>` and pass `--patch-server-url <mock>` to every command, vex and rollback included. Vendored needs `sha512` in the artifact integrity. Mirrors: another instance on another port, base `<port>/mirror`. Don't export `UV_PYTHON` with old uv. Old uv: `pip install --target <dir> uv==X`.

## Known non-bugs
Full list: `known-non-bugs/uv.md` (search with `git grep`, don't read it whole). The ones most likely to be re-filed:
- `pypi_uv_lock_revision_untested` on uv ≥ 0.12.22 locks (revision 5 > fixture-tested 3): informational.
- Hosted rollback refuses a lock whose only registry package is the patched one ("no sibling registry package…"): documented.
- Hosted refuses `exclude-newer-package` at scan and `no-binary` / `--only-binary` pylocks at rollback, with working remedies: documented.
- Hosted on a `no-sources` project is warn-only `redirect_uv_project_unsupported`, nothing written.
- Hosted never follows requirements `-r` includes (`redirect_requirements_entry_not_found`).
- Vendored `vex` attests from the committed artifact even while `.venv` is stale: documented.
- uv marker forks (one package at several versions) are refused in hosted and vendored.
- Rollback's `uv sync --reinstall-package` advice even where uv ≥ 0.8.18 reinstalls on a source change: conservative (#477).
- A mirror doesn't take over a pin on a `--patch-server-url` origin (`redirect_mirror_pin_not_moved`): per contract.
- Hosted `-g` is refused (exit 2) by design.
