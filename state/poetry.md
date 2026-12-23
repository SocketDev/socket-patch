[agent] Progress ledger for the scheduled Poetry bug-hunt routine (label pm:poetry).

Last run: 2026-12-23 (run 42), main `585a105`, latest release v5.2.0, newest Poetry 2.5.3 (this run used 1.1.15, 1.3.2, 1.8.5 and 2.5.3).

Compacted in run 29 from a 54 KB file. The per-run cell tables for runs 1–28 and the old known-non-bug list are in this file's git history on `bughunt/ledger` (commit `9326906`) and in `entries/poetry/`. Open bughunt issues: #2320, #2373 (both re-checked on `585a105`, 2026-12-23), #2426, #2634 (both re-checked on `585a105`, 2026-12-21), #2997 (r40). Closed since run 28: #450, #1105, #1184, #1589, #1615, #1635 (all fixed). #1114 (arch-audit, not bughunt) is still open, though #2229 says it fixes it.

## Coverage matrix

Linux only (macOS / Windows probes are switched off; see INSTRUCTIONS.md). The mock is a local patch API (r40 version serves six 1.16.0, certifi 2015.04.28, markupsafe 2.1.5 cp312 manylinux, urllib3 1.26.18 and answers only PEP 440-equal versions; r39 had six A / B plus toml 0.10.2; org routes: `--api-url` + `--org test-org --api-token fake`; grant sha512 must be SRI; the wheel URL must have the real `/patch/pypi/<name>/<ver>/<token>/<uuid>/<wheel>` shape or `vex` / `list` / rollback see no pin) that serves a deterministic patched copy of the real six 1.16.0 wheel (grant with sha256 + sha512, view, blob). Real Poetry, real PyPI (now reachable directly). A cell dated before 2026-11-11 counts as untested for the release.

| Workflow | Agent | Hosted | Vendored |
| --- | --- | --- | --- |
| Warm venv, `installer.modern-installation = false` (1.4–1.8) | n/a | fail #2373 (still on `585a105`, 2026-12-23) | fail #2373 (still on `585a105`, 2026-12-23) |
| Agent stale record after `poetry add` upgrade (#2515), marker-forked lock, shared PATH interpreter (#2603), root manifest over projects below (#2632) | apply / `--check` pass 2.4.3 (2026-12-09), 2.5.3 (2026-12-11); #2632 shape no false stale 2.4.3 (2026-12-11); `vex` fail #2634 | n/a | n/a |
| Agent record superseded by a lock-wired hosted patch (#2593, #2620): apply, `--check`, `list`, rollback; same-uuid record kept, other-uuid record dropped | pass 2.4.3, hand-wired url source (2026-12-09); same uuid 2.5.3 (2026-12-15) | pass 2.5.3 both shapes, 1.3.2 drop (2026-12-15) | n/a |
| Agent-mode `.dist-info/RECORD` rewrite (#2417): apply, re-apply, rollback byte-identical, `poetry add` upgrade / `remove` / `sync --without` drop the added file, `vex` | pass 1.3.2 (pip), 1.8.5 (modern + `modern-installation = false`, CRLF), 2.5.2 (in-project, out-of-tree, `python -m venv` with `lib64` link, `installer.no-binary`), PyYAML / python-dateutil dist-info names; v5.1.0-patched env warns every run without the before-blob, repairs with it (2026-12-03) | n/a | n/a |
| Common path: scan, re-scan, fresh install, import check, `vex`, rollback, reinstall; rollback / remove by purl, name, qualified purl, uuid (#2792) | pass 2.5.3 in-project incl. missing blobs + `repair` (2026-12-15), PEP 621 out-of-tree env (2026-12-11), 1.8.5 in-project incl. `install --sync` (2026-12-13) | pass 2.5.3 incl. every rollback / remove target spelling, 1.8.5 (2026-12-15), 2.5.3 PEP 621 (2026-12-13), 1.1.15, 1.3.2 (2026-12-07), 1.8.5, 2.5.2 (2026-12-05), PEP 621 `package-mode = false` + `poetry export` 2.5.2 (2026-12-07); rollback advice wrong on 1.1–1.3: fail #2320 | pass 2.5.3, 1.8.5 incl. `vendor --check` / `--revert` (2026-12-15), 2.5.3 PEP 621 (2026-12-13), 1.1.15, 1.3.2, 2.5.2 (2026-12-07), 1.8.5 (2026-12-05); revert advice wrong on 1.1–1.3: fail #2320 |
| Paths with space / unicode / `#`; out-of-tree env names (case, dots, >42 chars), symlinked cwd, relative `virtualenvs.path` | pass 2.5.2 (2026-12-05) | pass 2.5.2 (2026-12-07) | pass 2.5.2 (2026-12-05) |
| Credential redaction (#2445): credentialed `[package.source]` URL in refusals / warnings / `--json` | n/a | pass 2.5.2 (2026-12-05) | pass 2.5.2 (2026-12-05) |
| Compiled wheel with macOS + manylinux + sdist records, every #2688 id spelling: apply, `--check`, rollback, `sync`, `vex` | pass 2.4.3 (2026-12-11; v5.2.0 applied the sdist record over the wheel's), single manylinux record markupsafe 2.5.3 (2026-12-19); `vex` fail #2426 (`hash_mismatch` for the other platform's record) | platform wheel refused before writing, documented, markupsafe 2.5.3 (2026-12-19) | pass markupsafe 2.5.3 incl. `vendor_platform_locked` warning, `--revert` (2026-12-19) |
| PyPI release with several records (wheel + sdist, platform wheels; #2409): apply, `apply --check`, rollback, `vex` | apply / check / rollback pass 1.3.2, 1.8.5, 2.5.2 incl. `installer.no-binary` local build (2026-12-01); `vex` fail #2426 | untested | untested (`own_wheel_record`) |
| Mode switch hosted → vendored → hosted, agent → hosted, fresh install after each, rollback (#2838 one ledger entry) | agent → hosted pass 2.5.3 (2026-12-15) | pass 2.5.3 agent+hosted → vendored → hosted (2026-12-15) | pass 2.5.3 (2026-12-15) |
| Lock formats 1.0 / 1.1 / 2.0 / 2.1, CRLF / mixed EOL, hand-edited units; 2.5.3 over a 1.8.5 lock 2.0 | 1.0 (Poetry 1.0.10) / 1.1 (1.1.15) common path + stale record after `add` pass (2026-12-21) | 1.0 (Poetry 1.0.10, pip 24) / 1.1 / 2.0 / 2.1 pass (2026-11-29); full CRLF 2.5.3 rollback byte-identical, 2.5.3 over 1.8.5 lock 2.0 incl. relock to 2.1 (2026-12-15) | 1.0 / 1.1 / 2.1 pass (2026-11-29); full CRLF 2.5.3, 2.5.3 over 1.8.5 lock 2.0 (2026-12-15) |
| PEP 440 respelled release (certifi 2015.04.28 locked as 2015.4.28, #2913 / #2972) | pass 2.5.3 wheel + `installer.no-binary` sdist (2026-12-19) | refused, #2972 (not bughunt) | refused, #2972 (not bughunt) |
| Package that declares extras (urllib3 `socks`) | n/a | pass 2.5.3 incl. `lock`, `sync`, rollback (2026-12-19) | pass 2.5.3 incl. `--revert` (2026-12-19) |
| Groups, extras, markers, PEP 735 `[dependency-groups]`, `install --sync` / `sync`, `--without`, transitive dep, optional group | optional group not installed / `--with` / `sync` removal 2.5.3 pass (2026-12-21) | pass 2.5.3 transitive six (python-dateutil) + optional group `--with` (2026-12-15), 1.8.5 `install --sync --without dev` after rollback (2026-12-13), 2.5.2 (2026-11-29); PEP 621 extra + `--all-extras` / `lock` / `sync` 2.5.3 (2026-12-13), extras 1.8.5 + 2.5.2, PEP 735 2.5.2 (2026-12-05) | pass 2.5.3 transitive + optional group (2026-12-15), 2.5.2 (2026-11-29); extras 1.8.5 + 2.5.2, PEP 735 2.5.2 (2026-12-05) |
| Sources with priority (primary / secondary / supplemental / explicit / default), `source = "pypi"` pins | n/a | named primary mirror refused before writing 2.5.3 (2026-12-13, documented), supplemental 2.5.2, explicit + primary 1.8.5 pass (2026-11-29); `source = "pypi"` 2.5.2 pass, 1.8.5 refused as documented (2026-12-07) | supplemental 2.5.2 pass (2026-11-29); `source = "pypi"` 2.5.2 pass, 1.8.5 refused (2026-12-07) |
| `socket.yml` `ignorePackages` / `--package` under PEP 440 respellings (#2896) | pass 2.5.3 (2026-12-17) | pass 2.5.3 (2026-12-17) | pass 2.5.3 (2026-12-17) |
| `poetry export` requirements.txt beside the pin | n/a | pass 2.5.3, `pip --require-hashes` patched, rollback (2026-12-17) | #2550 (not bughunt) |
| Path / URL / git deps of the patched package | n/a | refused before writing (documented, r12) | refused before writing (documented) |
| Venv discovery: in-project, default path, `virtualenvs.path` templates, `envs.toml`, `env use`, `VIRTUAL_ENV` / conda | two envs + `env use`: apply patches the activated env 2.5.3 (2026-12-19); rollback / remove after switching env fail #2997 (2.5.3, 1.8.5); `scan --prune` after a two-env upgrade drops the other env's record, #2572 (2026-12-23); `XDG_CONFIG_HOME`, `POETRY_CONFIG_DIR`, `cache-dir`, `POETRY_CACHE_DIR`, `XDG_CACHE_HOME`, `{cache-dir}` placeholder, env over local `poetry.toml`, `in-project = false` beside `.venv` pass 2.5.3 (2026-12-21) | VEX stale check, out-of-tree `virtualenvs.path` 2.5.2 pass (2026-12-07) | n/a |
| `virtualenvs.create = false` / system-site-packages | lockless PEP 621 Poetry 2.5.2 into the PATH interpreter: scoped to 1 package, apply + rollback pass (2026-11-29, #2170); system-site venv over base dpkg six patches the base copy, by design #1419 (2026-12-23) | pass 2.5.3 `create = false` into an activated venv + system-site venv over base six (2026-12-23) | pass 2.5.3 both shapes (2026-12-23) |
| Relock after patch (`poetry lock`, `add --lock`, cross-major relock) | n/a | 2.5.3 `lock` keeps the pin, `add` keeps it, `lock --regenerate` drops it and re-scan restores it (2026-12-13); 2.5→1.8 `lock --no-update` + rollback pass (2026-11-29) | 1.8→2.5 and 2.5→1.8 relock + `vendor --revert` pass (#1615, 2026-11-29) |
| Dotted / underscored dist names (`backports.tarfile`, `typing_extensions`), lock 1.1 pretty name vs canonical | pass 1.1.15, 2.5.3 (2026-12-23) | pass 1.1.15, 1.3.2, 1.8.5, 2.5.3 (2026-12-23) | pass 1.1.15, 1.3.2, 1.8.5, 2.5.3 (2026-12-23) |
| Supersede A → B, `remove` of one of two packages | pass 2.5.3 A → B incl. rollback (2026-12-17) | pass 2.5.3 A → B + `remove` toml of two + rollback six, 1.8.5 A → B (2026-12-17) | pass 2.5.3 A → B + `--revert` (2026-12-17) |
| Global mode `-g` / cross-scope rollback | pass 2.5.3 both directions, remedy names `-g` (2026-12-19) | n/a | n/a |
| Ownership / mode of rewritten `poetry.lock` (root run on uid-1000 tree) | pass pre-release | #1635 fixed, not re-run | lock keeps owner (2026-11-29); `.socket/` stays root-owned, so the owner's `vendor --revert` fails (documented follow-up in PR #1636) |
| Poetry 0.12 (must be refused for hosted) | untested | refused on main, hand-written 0.12 lock (2026-12-13, exit 0, lock untouched) | rewrite + revert byte-identical on main (2026-12-13); 0.12.17 install (2026-11-29) |

## Backlog

1. Re-check #2997, #2426 and #2634 next (#2373 / #2320 re-checked 2026-12-23).
2. Vendored scan over a multi-record release (wheel + sdist) with Poetry: `own_wheel_record` picks the installed wheel's record; `installer.no-binary` local build (no own record). Needs vendor artifact routes per record in the mock. The r42 mock (multi-package, canonical-name matching) is a good base.
3. Hosted / vendored multi-record release (several records for one purl): untested cells in the matrix.
4. Agent cells for Poetry 0.12 (expect a clean refusal or no-op) and ownership of agent-written files (pre-release only).
5. Hosted / vendored on Poetry 1.0.10 with a dotted name (lock 1.0 pretty name), and Poetry 2.x `[tool.poetry.requires-plugins]` (lead r24, needs a maintainer call on scope).
6. Lead (r29), not filed: since #2243, a PyPI patch's VEX product keeps `?artifact_id=…` (by design). If Grype / Trivy compare qualifiers, the document suppresses nothing for PyPI findings. r32: grype's DB host is refused by the proxy, so still blocked.
7. Lead (r14): with `virtualenvs.create = false`, the project fallback patches the system interpreter's dpkg-owned copy. Same class as the #1419 base-copy behaviour (pip known-non-bugs); needs a maintainer call only if that changes.

## Known non-bugs

The full list is in `known-non-bugs/poetry.md`; search it with `git grep`. These are the ones most likely to be re-filed:

- patches-api / api.socket.dev are blocked from the sandbox. Use a local mock with `--api-url` and set `SOCKET_PATCH_SERVER_URL` to the mock so `list`, `vex` and rollback see the hosted origin.
- On Poetry 1.1–1.3, a warm venv keeps upstream bytes after a hosted rewrite, even when Poetry prints "Updating six". Documented, and flagged `redirect_poetry_stale_install_risk`.
- On Poetry < 1.4, vendored warns `pypi_poetry_integrity_unverified` and hosted warns `redirect_poetry_stale_install_risk`. Both are deliberate.
- A user-authored `[package.source]` (mirror default source, git, path, URL) is refused before writing by hosted and vendored. Documented.
- Forked locks (one package at two versions by marker) are refused. Documented.
- `scan` with no `--mode` on a fresh project is hosted (documented default); agent cells need `--mode agent`.
- pypi is cwd-only: running from a subdirectory doesn't find the project. Use `--cwd`.
- Hosted rollback re-renders a hand-edited unit in Poetry's canonical layout. There's no byte-layout guarantee.
- A mock that rebuilds its wheel on each request breaks `poetry install` hash checks. Build it deterministically.
- `poetry check --lock` fails on Poetry 1.1 / 1.2 on its own.
- Poetry 1.0 + pip 22.3 / 23.0 refuse the hosted wheel's `#sha256=…&` fragment. Documented.
