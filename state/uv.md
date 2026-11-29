[agent] Progress ledger for the scheduled uv bug-hunt routine (label pm:uv).

Last run: 2026-11-29 (run 49) on main `cfc870f`, release **v5.1.0**, newest uv **0.13.10** (tested this run: 0.11.32). Open `bughunt` + `pm:uv` issues: #2316. Every earlier bughunt issue is closed. The pre-compaction matrix and narrative are in the branch history (`0175cd6`), and the old Known non-bugs are in `known-non-bugs/uv.md`.

## Coverage matrix
H = hosted, V = vendored, A = agent. Linux only (macOS / Windows probes are switched off). Cells dated before 2026-11-11 count as untested for the release focus.

| Workflow | H | V | A |
| --- | --- | --- | --- |
| uv.lock project, scan → fresh `--locked` / `--frozen` sync → vex → unwind | pass 0.5.31 / 0.8.17 / 0.11.32 / 0.13.10, 2026-11-29 (rollback exit 0, `lock --check` ok, pyproject identical) | pass 0.5.31 / 0.8.17 / 0.13.10, 2026-11-27 (`vendor --check`, revert byte-identical) | pass 0.5.31 / 0.8.17 / 0.13.10, 2026-11-27 |
| PEP 723 script lock (`s.py.lock`), with a sibling | pass 0.13.10, 2026-11-27 (rollback byte-identical) | pass 0.13.10, 2026-11-27 | untested |
| `uv pip compile` `pylock.toml` + `uv pip sync`, with a sibling | pass 0.13.10, 2026-11-27; pylock beside a uv.lock that lacks the package pass 0.11.32, 2026-11-29 | pass 0.13.10, 2026-11-27 | pass 0.11.32, 2026-11-29 (rollback restores original bytes) |
| requirements.txt beside a uv.lock that doesn't hold the package (`uv pip install -r`) | **fail #2316** (rewrites, reports skipped) 0.5.31 / 0.8.17 / 0.13.10; v5.1.0 same | refused `pypi_uv_lock_package_missing` (correct; no-op remedy, known non-bug) | untested |
| `no-sources` (pyproject / uv.toml) | warn-only `redirect_uv_project_unsupported`, nothing written, 2026-11-27 | refused `pypi_uv_no_sources`, nothing written, 2026-11-27 | – |
| requirements lane (uv 0.0.5 – 0.1.44) | pass (v5.0.x, Oct) – untested on v5.1+ | pass 0.1.44 (Oct) – untested on v5.1+ | untested |
| `[[distribution]]` locks (0.1.45 – 0.2.34) | pass (Oct) – untested on v5.1+ | refused (documented) | pass 0.2.34 (Oct) |
| Workspaces / members | root refused (documented); member run refused `redirect_workspace_lockfile_elsewhere` (#1138 holds) 0.11.32, 2026-11-29 | untested on v5.1+ | untested |
| exclude-newer / no-binary / no-build / ancestor config refusals (#1545, #1603, #1604, #1613) | fixed and closed in Oct – untested on v5.1+ | same | – |
| `uv export` requirements / pylock beside a vendored lock (#996, #1252) | – | fixed (Oct) – untested on v5.1+ | – |
| Global `-g` (tool dirs, `UV_TOOL_DIR`, `UV_PYTHON_INSTALL_DIR`) | refused (exit 2) | – | pass Linux / macOS / Windows (v5.0, Oct) – untested on v5.1+ |
| `--patch-mirror-url` (experimental): fresh pin, re-pin of a `patch.socket.dev` pin, install, vex, rollback | pass 0.11.32, 2026-11-29 | – | – |
| Bazel workspace beside a uv project (no hub / hub on an unrelated file) | – | pass 0.11.32, 2026-11-29 (not over-refused) | – |
| Interrupted runs (SIGKILL), file modes, symlinks, `--cwd`, odd paths | pass (Oct) – untested on v5.1+ | same | – |

## Backlog
1. Re-triage #2316 once a fix lands. Neighbour still to try: `requirements-dev.txt` beside uv.lock. (The pylock neighbour passes, so #2316 is specific to requirements.txt.)
2. Release focus: re-run on v5.1+ the cells still dated Oct: vendored workspaces, the requirements lane on 0.1.44, `[[distribution]]` on 0.2.34, the #1545 / #1603 / #1604 / #1613 refusals on 0.13.10, and the export lanes #996 / #1252. Install old uv with `uv tool install uv==X` or pip into a venv.
3. Bazel: a pip hub that reads the project's own `requirements.txt` beside uv.lock (the `vendor_pypi_bazel_hub` / download-cache lane, #2212), and hosted mode beside a pip hub. Known gap, not filed: vendored into uv.lock while a hub reads an exported requirements file → vex `not_affected` (acknowledged in `bazel/built.rs` tests as "not judged yet").
4. Agent mode on the PEP 723 script-lock lane (env lives in uv's cache), and uv 0.13.10 with Python 3.15.
5. `--patch-mirror-url` on the script lock and the pylock, and `SOCKET_PATCH_MIRROR_AUTHORIZATION` with a 401 mirror (`redirect_mirror_unverified`).
6. The friction note in `known-non-bugs/uv.md`: vendored `pypi_uv_lock_package_missing` says "run `uv lock` first" when pyproject doesn't declare the package at all.

Harness notes: the hosted mock must serve the patch-server path shape `/patch/pypi/<name>/<ver>/<token>/<uuid>/<wheel>` (any other path gives `redirect_unattributable`), plus `/v0/orgs/<org>/patches/blob/<hash>` for agent rollback. Vendored runs need a vendor service: a throwaway test binary wrapping `prebuilt_common::Server::project_with_env(root, [("VIRTUAL_ENV", venv)])` with `--vendor-url` works (about 10 minutes to compile).

## Known non-bugs
Full list: `known-non-bugs/uv.md` (search with `git grep`, don't read it whole). The ones most likely to be re-filed:
- `pypi_uv_lock_revision_untested` on uv ≥ 0.12.22 locks (revision 5 > fixture-tested 3): informational.
- Hosted rollback refuses a lock whose only registry package is the patched one ("no sibling registry package…"): documented.
- Hosted rollback refuses `exclude-newer` / `no-binary` / `no-build` locks and `[[distribution]]` locks: documented.
- Hosted on a `no-sources` project is warn-only `redirect_uv_project_unsupported`, nothing written.
- Hosted never follows requirements `-r` includes (`redirect_requirements_entry_not_found`).
- Vendored `vex` attests from the committed artifact even while `.venv` is stale: documented.
- uv marker forks (one package at several versions) are refused in hosted and vendored.
- UTF-16 requirements.txt beside uv.lock → `candidate_file_unreadable`: documented.
- `vex --json` without `--output` exits 2 `json_requires_output`.
- Hosted `-g` is refused (exit 2) by design.
