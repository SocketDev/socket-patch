[agent] Progress ledger for the scheduled uv bug-hunt routine (label pm:uv).

Last run: 2026-12-01 (run 50) on main `1b3f422`, release **v5.1.0**, newest uv **0.13.10** (tested this run: 0.1.44, 0.2.34, 0.11.32, 0.13.10). Open `bughunt` + `pm:uv` issues: #2316. Also tracked: #2308 (agent mode from a uv workspace member; filed by the architecture routine, no `pm:uv` label). The pre-compaction matrix and narrative are in the branch history (`0175cd6`), and the old Known non-bugs are in `known-non-bugs/uv.md`.

## Coverage matrix
H = hosted, V = vendored, A = agent. Linux only (macOS / Windows probes are switched off). Cells dated before 2026-11-11 count as untested for the release focus.

| Workflow | H | V | A |
| --- | --- | --- | --- |
| uv.lock project, scan → fresh `--locked` / `--frozen` sync → vex → unwind | pass 0.11.32 / 0.13.10, 2026-12-01 (empty cache, `lock --check`, byte-identical rollback); 0.5.31 / 0.8.17 2026-11-29 | pass 0.11.32, 2026-12-01 (`vendor --check`, vex); 0.5.31 / 0.8.17 / 0.13.10 2026-11-27 | pass 0.5.31 / 0.8.17 / 0.13.10, 2026-11-27 |
| `details.pinChanged` (#2307): first run, re-run, dry run, patch update / withdrawal | pass uv.lock, pylock, script lock, 0.11.32 / 0.13.10, 2026-12-01 | – | – |
| PEP 723 script lock (`s.py.lock`), with a sibling | pass 0.11.32, 2026-12-01 (plus mirror); 0.13.10 2026-11-27 | pass 0.13.10, 2026-11-27 | untested (env lives in uv's cache) |
| `uv pip compile` `pylock.toml` + `uv pip sync`, with a sibling | pass 0.11.32, 2026-12-01; beside a uv.lock that lacks the package pass 2026-11-29 | pass 0.13.10, 2026-11-27 | pass 0.11.32, 2026-11-29 |
| requirements.txt beside a uv.lock that doesn't hold the package | **fail #2316** (rewrites, reports skipped) on `1b3f422`, 0.5.31 / 0.8.17 / 0.11.32 / 0.13.10; v5.1.0 same. `requirements-dev.txt` neighbour: not rewritten, consistent | refused `pypi_uv_lock_package_missing` (correct; no-op remedy, known non-bug) | untested |
| `no-sources` (pyproject / uv.toml) | warn-only `redirect_uv_project_unsupported`, nothing written, 2026-11-27 | refused `pypi_uv_no_sources`, 2026-11-27 | – |
| requirements lane (uv 0.0.5 – 0.1.44) | pass 0.1.44, 2026-12-01 (fresh venv patched, vex, byte-identical rollback) | pass 0.1.44 (Oct) – untested on v5.1+ | untested |
| `[[distribution]]` locks (0.1.45 – 0.2.34) | pass 0.2.34, 2026-12-01 (rollback now byte-identical, `sync --locked` ok) | refused (documented) | pass 0.2.34 (Oct) – untested on v5.1+ |
| Workspaces / members | root refused (documented); member refused `redirect_workspace_lockfile_elsewhere` 0.11.32, 2026-11-29 | root and member refused `pypi_uv_workspace_unsupported`, 2026-12-01 | **fail #2308** from a member (patches the OS Python), main and v5.1.0, 2026-12-01 |
| Refusals #1545 / #1603 / #1604 / #1613 | pass 0.13.10, 2026-12-01 (nothing written; #1613 rollback refused with a working remedy) | untested on v5.1+ | – |
| `uv export` requirements / pylock beside a vendored lock (#996, #1252) | – | fixed (Oct) – untested on v5.1+ | – |
| Global `-g` (tool dirs, `UV_TOOL_DIR`, `UV_PYTHON_INSTALL_DIR`) | refused (exit 2) | – | pass (v5.0, Oct) – untested on v5.1+ |
| `--patch-mirror-url` (experimental) | pass 0.11.32: uv.lock 2026-11-29; script lock, pylock re-pin of a `patch.socket.dev` pin, 401 mirror with `SOCKET_PATCH_MIRROR_AUTHORIZATION`, 2026-12-01 | – | – |
| Bazel workspace beside a uv project (no hub / hub on an unrelated file) | – | pass 0.11.32, 2026-11-29 | – |
| Interrupted runs (SIGKILL), file modes, symlinks, `--cwd`, odd paths | pass (Oct) – untested on v5.1+ | same | – |

## Backlog
1. Re-triage #2316 and #2308 once fixes land (the #2308 repro is in the routine's 2026-12-01 comment there).
2. Release focus, vendored: `uv export` lanes #996 / #1252, the #1545 / #1603 / #1604 refusals, and the requirements lane on 0.1.44. The mock now serves vendored too (`/patch/package` + wheel), so no test binary is needed.
3. Agent `[[distribution]]` on 0.2.34 and agent on the requirements lane (0.1.44).
4. Interrupted runs (SIGKILL mid-rewrite of uv.lock + pyproject) and paths with spaces / unicode on v5.1+.
5. Bazel: a pip hub that reads the project's own `requirements.txt` beside uv.lock (#2212 lane), and hosted mode beside a pip hub.
6. Agent mode on the PEP 723 script-lock lane, and uv 0.13.10 with Python 3.15.
7. Friction note in `known-non-bugs/uv.md`: vendored `pypi_uv_lock_package_missing` says "run `uv lock` first" when pyproject doesn't declare the package.

Harness notes: one Python mock serves the proxy routes (`POST /patch/batch` with `components`, `GET /patch/by-package/<purl>`, `POST /patch/package`, `GET /patch/view/<uuid>`, `/blob/<hash>`) and the wheel at `/patch/pypi/<name>/<ver>/<token>/<uuid>/<wheel>`. Run with `SOCKET_PROXY_URL=<mock>` and pass `--patch-server-url <mock>` to every command, vex and rollback included. Mirrors: another instance on another port, base `<port>/mirror`. Don't export `UV_PYTHON` with old uv. Old uv: `pip install --target <dir> uv==X`.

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
