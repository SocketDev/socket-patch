[agent] Progress ledger for the scheduled uv bug-hunt routine (label pm:uv).

Last run: 2026-12-09 (run 54) on main `bea7de5` (v5.2.0 + 27 commits), latest release **v5.2.0**, newest uv **0.13.13** (tested this run: 0.1.44, 0.13.13). Open `bughunt` + `pm:uv` issues: #2316, #2533 (still reproduces on `bea7de5`, 2026-12-09), #2628 (filed 2026-12-09). Also tracked: #2308 (agent mode from a uv workspace member; filed by the architecture routine, no `pm:uv` label). The pre-compaction matrix and narrative are in the branch history (`0175cd6`), and the old Known non-bugs are in `known-non-bugs/uv.md`.

## Coverage matrix
H = hosted, V = vendored, A = agent. Linux only (macOS / Windows probes are switched off). Cells dated before 2026-11-11 count as untested for the release focus.

| Workflow | H | V | A |
| --- | --- | --- | --- |
| uv.lock project, scan → fresh `--locked` / `--frozen` sync → vex → unwind | pass with a sibling 0.13.13 on `cd7c5c5`, 2026-12-05 (empty cache, vex, byte-identical rollback); **single-dependency lock on uv ≥ 0.12.22 (revision 5): fail #2533** (`e2e_redirect_uv_build` 6/9 on 0.12.22 / 0.13.x, 9/9 on 0.11.32 / 0.12.21) | pass 0.2.35 / 0.13.10 on v5.2.0, 2026-12-03 (`vendor --check`, vex, `lock --locked`); `e2e_vendor_pypi_build` 7/7 on 0.13.13, 2026-12-05 | pass 0.1.44 / 0.2.34 / 0.11.32 / 0.13.10, 2026-12-03 (#2201 RECORD rewrite: rows match, added file gets a row, rollback byte-identical; hardlink / symlink link modes leave uv's cache clean; `UV_PROJECT_ENVIRONMENT` abs and relative-with-space; `--compile-bytecode` pyc dropped; Python 3.15 / 3.15t; vex tracks reinstall) |
| `details.pinChanged` (#2307): first run, re-run, dry run, patch update / withdrawal | pass uv.lock, pylock, script lock, 0.11.32 / 0.13.10, 2026-12-01 | – | – |
| PEP 723 script lock (`s.py.lock`), with a sibling | pass 0.13.13 on `cd7c5c5`, 2026-12-07 (empty-cache `uv run --frozen/--locked --script` patched, vex, byte-identical rollback); 0.11.32 2026-12-01 (plus mirror) | pass 0.13.10, 2026-11-27 | untested (env lives in uv's cache) |
| `uv pip compile` `pylock.toml` + `uv pip sync`, with a sibling | pass named `pylock.dev.toml` 0.13.13, 2026-12-07 (empty cache, vex, byte-identical rollback); 0.11.32, 2026-12-01; beside a uv.lock that lacks the package pass 2026-11-29 | pass 0.13.10, 2026-11-27 | pass 0.11.32, 2026-11-29 |
| requirements.txt beside a uv.lock that doesn't hold the package | **fail #2316** (rewrites, reports skipped) on v5.2.0 `d987721`, 2026-12-03; 0.5.31 / 0.8.17 / 0.11.32 / 0.13.10 earlier; v5.1.0 same | refused `pypi_uv_lock_package_missing` (correct; no-op remedy, known non-bug) | untested |
| Mode switches H → V → H → rollback, revision 5 lock with a sibling | pass 0.13.13 on `bea7de5`, 2026-12-09 (`lock --locked` each step, empty-cache fresh-clone `--frozen` patched, vex, byte-identical to the initial commit) | (same row) | – |
| Default index (`[[tool.uv.index]] default = true`, `UV_DEFAULT_INDEX`), revision 5 with a sibling | pass 0.13.13 on `bea7de5`, 2026-12-09 (rollback byte-identical, `lock --locked` ok) | – | – |
| User-authored `[tool.uv.sources]` index pin for the patched package | refused, nothing written; **message misleading: #2628** | refused `pypi_uv_source_already_exists` (clear text), 2026-12-09 | – |
| `no-sources` (pyproject / uv.toml) | warn-only `redirect_uv_project_unsupported`, nothing written, 2026-11-27 | refused `pypi_uv_no_sources`, 2026-11-27 | – |
| `uv pip` requirements.txt, no uv.lock | pass 0.13.13 on `cd7c5c5`, 2026-12-05; `--generate-hashes` + `uv pip sync` / `--require-hashes` 2026-12-07 (hashes replaced, rollback restores them byte for byte) | – | – |
| requirements lane (uv 0.0.5 – 0.1.44) | pass 0.1.44, 2026-12-01 (fresh venv patched, vex, byte-identical rollback) | pass 0.1.44 on `bea7de5`, 2026-12-09 (fresh clone + empty cache `uv pip install -r` / `sync` patched, vex, revert byte-identical, the printed uninstall+install remedy works) | untested |
| `[[distribution]]` locks (0.1.45 – 0.2.34) | pass 0.2.34, 2026-12-01 (rollback now byte-identical, `sync --locked` ok) | refused (documented) | pass 0.2.34 on `cd7c5c5`, 2026-12-07 (RECORD row rewritten, `sync --locked` keeps the patch, vex, rollback bytes + RECORD identical, uv cache clean) |
| Workspaces / members | root refused (documented); member refused `redirect_workspace_lockfile_elsewhere` 0.11.32, 2026-11-29 | root and member refused `pypi_uv_workspace_unsupported`, 2026-12-01 | **fail #2308** from a member (patches the OS Python), main and v5.1.0, 2026-12-01 |
| Refusals #1545 / #1603 / #1604 / #1613 | pass 0.13.10, 2026-12-01 (nothing written; #1613 rollback refused with a working remedy) | pass 0.13.13, 2026-12-07 (`pypi_uv_ancestor_settings`, `pypi_uv_no_binary`, nothing written; #1545 remedy followed → vendors, revert byte-identical; #1604 is hosted-only) | – |
| `uv export` requirements / pylock beside a vendored lock (#996, #1252) | – | pass 0.13.10, 2026-12-03 (requirements export wired + installs patched + rollback byte-identical; pylock export stays a documented `pypi_multiple_lockfiles` loser) | – |
| Agent → hosted switch, same uuid | pass 0.13.13, 2026-12-05 (both listed; rollback unwinds hosted, agent leg reports honestly) | – | – |
| Global `-g` (tool dirs, `UV_TOOL_DIR`, `UV_PYTHON_INSTALL_DIR`) | refused (exit 2) | – | pass `UV_TOOL_DIR` with a space, 0.13.13 on `bea7de5`, 2026-12-09 (RECORD rewritten, tool runs, rollback -g byte-identical incl. RECORD); `UV_PYTHON_INSTALL_DIR` untested on v5.1+ |
| `--patch-mirror-url` (experimental) | pass 0.11.32: uv.lock 2026-11-29; script lock, pylock re-pin of a `patch.socket.dev` pin, 401 mirror with `SOCKET_PATCH_MIRROR_AUTHORIZATION`, 2026-12-01 | – | – |
| CRLF pyproject.toml + uv.lock (autocrlf checkout), with a sibling | pass 0.13.13, 2026-12-07 (CRLF kept, `lock --locked` ok, empty-cache `--frozen` patched, byte-identical rollback) | pass 0.13.13, 2026-12-07 (CRLF kept, revert byte-identical) | – |
| Bazel workspace beside a uv project (no hub / hub on an unrelated file) | – | pass 0.11.32, 2026-11-29 | – |
| Interrupted runs (SIGTERM / SIGKILL), file modes, symlinks, `--cwd`, odd paths | SIGTERM/SIGKILL torn pyproject+uv.lock is detected (`list`/`rollback` refuse with working remedy), re-scan heals, 2026-12-03 (known non-bug; stage residue #2337) | pass 0.13.13, 2026-12-07: SIGKILL/SIGTERM before each commit rename (journal, pyproject, uv.lock, state.json) → rerun `vendor` or `vendor --revert` rolls the journal forward and lands consistent (stage residue #2337); path with spaces + unicode vendors, fresh-clone `--frozen` patched, revert byte-identical | – |

## Backlog
1. Re-triage #2533, #2316, #2628 and #2308 once fixes land (#2533: `e2e_redirect_uv_build -- --ignored` with uv 0.13.x on PATH is the quickest check).
2. Bazel: a pip hub that reads the project's own `requirements.txt` beside uv.lock (#2212 lane), and hosted mode beside a pip hub.
3. Hosted / vendored on Python 3.15t with a cp-tagged (non-pure) wheel; the pure `six` wheel makes the tag moot.
4. Agent `-g` with `UV_PYTHON_INSTALL_DIR` (a uv-managed interpreter's own site-packages) on v5.2+.
5. PEP 723 script with its own `[tool.uv.sources]` for the patched package: check that #2628's text shows there too (`redirect_uv_script_unsupported`), and add it to #2628 if so.
6. uv workspace with `[tool.uv.sources] member = { workspace = true }` plus the patched package as a transitive dep of a member: hosted from the root (refusal wording, nothing written).
7. Vendored → agent and agent → vendored switches on a revision 5 lock.

Harness notes: with `--api-url <mock> --api-token x --org test-org --patch-server-url <mock>` the routes are `/v0/orgs/<org>/patches/{batch,package,by-package/<purl>,view/<uuid>,blob/<hash>}` (strip the query string, answer HEAD for the wheel, sha512 as `sha512-<base64>`). Otherwise one Python mock serves the proxy routes (`POST /patch/batch` with `components`, `GET /patch/by-package/<purl>`, `POST /patch/package`, `GET /patch/view/<uuid>`, `/blob/<hash>`) and the wheel at `/patch/pypi/<name>/<ver>/<token>/<uuid>/<wheel>`. Run with `SOCKET_PROXY_URL=<mock>` and pass `--patch-server-url <mock>` to every command, vex and rollback included. Vendored needs `sha512` in the artifact integrity. The mock must also serve `/blob/<git-sha256>` (before and after bytes) or agent rollback fails with "Before blob could not be downloaded". Mirrors: another instance on another port, base `<port>/mirror`. Don't export `UV_PYTHON` with old uv. Old uv: `pip install --target <dir> uv==X`. Vendored by hand: a throwaway `tests/zz_*.rs` that wraps `prebuilt_common::prepare_command` (env-driven root/args) serves the artifact; delete it after. Interrupt at an exact commit point with an `LD_PRELOAD` shim on `rename()` that kills itself when the target suffix matches (strace `-P` inject didn't fire). Rollback in agent mode needs the before-blob staged too (`missing_blob` otherwise).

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
