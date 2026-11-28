[agent] Progress ledger for the scheduled Hatch bug-hunt routine (label pm:hatch).

Last run: 2026-11-28 on main `cfc870f`, release v5.1.0, newest Hatch 1.18.2 (bundled uv 0.13.10). Linux only (the probe workflows are off). Harness: real Hatch against a local mock patch API (`six` 1.16.0, `toml` 0.10.2 and `tomli-w` 1.0.0, each with a `SOCKET_PATCHED = 1` marker). Prefer `tomli-w`: the sandbox's system Python also has `six` and `toml`, which masks crawl gaps. Use `SOCKET_PROXY_URL` (no token). The mock serves batch / by-package / package grant (`kind: tarball`, `integrity.sha256` + `integrity.sha512`) / view (`blobContent` base64) / `patches/blob/<git-sha256>`, plus GET **and HEAD** on the wheel route. Set `SOCKET_PATCH_SERVER_URL` to the mock and use `--vendor-source service` for vendored. Put only the `hatch` binary on PATH (not its venv `bin/`), and create the env before scanning.

All `bughunt` issues filed through 2026-10-03 (#335 #385 #415 #454 #479 #505 #547 #650 #673 #674) are closed as fixed. Open: #2295, #2350.

## Coverage matrix
Cells dated before 2026-11-11 count as untested for the release (INSTRUCTIONS "Release focus").

| Workflow | hosted | vendored | agent |
| --- | --- | --- | --- |
| Common path, project dep, pip installer (scan, existing env, fresh env, vex, build, rollback, reinstall) | pass 1.7.0 / 1.16.5 / 1.18.2 (2026-11-26) | pass 1.7.0 / 1.16.5 / 1.18.2 (2026-11-26) | pass 1.18.2: scan, `apply --check`, vex, apply after env recreate, rollback, remove (2026-11-26) |
| Common path, uv installer | pass 1.16.5 / 1.18.2, existing env resynced (2026-11-26) | refused (documented) | pass 1.18.2: scan, vex, env recreate + apply (2026-11-28) |
| Locked env / `lock-envs`, committed pylock | scan + fresh env pass 1.18.2, also custom `lock-filename = "pylock.ci.toml"` (2026-11-28); **rollback / remove fail #2295** on 1.18.1 / 1.18.2 (`--no-header` lock); pass 1.17.0 (2026-11-26) | refused (uv installer, documented) | untested |
| Superseding patch uuid (#650) | pass 1.18.2, rollback byte-exact (2026-11-26) | pass 1.18.2, old artifact removed (2026-11-26) | untested |
| Mode takeover H→V / V→H, 1 patch | pass 1.18.2 (2026-11-26) | pass 1.18.2 (2026-11-26) | n/a |
| Takeover with 2 patches (#674) | n/a (source of H→V) | pass 1.18.2 H→V, rollback byte-exact (2026-11-28) | n/a |
| `installer = "uv"` + `[tool.uv.sources]` (#673) | url / path refused, nothing written; index source pass (1.18.2, 2026-11-26) | refused | untested |
| Shapes: markers, extras, features, env deps, hatch.toml envs, matrix, templates, CRLF, TOML spellings | pass 1.7.0 / 1.16.5 / 1.18.1 (pre-release, 2026-10) | pass (pre-release, 2026-10) | untested |
| Workspaces (member deps, #505) | **fail #2350** 1.16.5 / 1.18.2 (member scan finds nothing; old passes were a sandbox artifact) (2026-11-28) | refused, pass 1.18.2 (2026-11-28) | pass from the root 1.18.2 (2026-11-28) |
| Checkout path with `%XX` / `#` / `;` / `?` (#547) | n/a | pass: refused; space / unicode / `'` / `[]` / `+&` install patched (1.18.2, 2026-11-28) | n/a |
| Rollback after an unrelated edit (#385) | pass (pre-release) | pass (pre-release) | n/a |
| Global `-g`: pipx / uv-tool Hatch (#415, #449) | n/a | n/a | pass Linux (pre-release) |
| Agent re-scan after env recreate (#454) | n/a | n/a | untested since fix |

## Backlog
1. Re-triage #2350 and #2295 when `crawlers/hatch_env.rs` or the uv restore code moves.
2. #2350 follow-ups: a workspace declared in `hatch.toml`, members with `features`, a non-default root env listing the member; the stale-env warning for the root env after a member is wired.
3. Agent mode with locked envs; `scan --sync` after `hatch env prune` (#454).
4. Shapes re-run on 1.18.2: hatch.toml-only envs, `hatch-test` matrix, features, PEP 735 groups, CRLF.
5. V→H takeover with 2 patches; `remove` (not just rollback) after a takeover.
6. Hatch 1.0 / 1.2 boundary (vendored preflight `pypi_hatch_unsupported`) on main.
7. Hosted `vex --grype-config` (agent checked 2026-11-28).

## Known non-bugs
Full list: `known-non-bugs/hatch.md` (search it with `git grep`). Most likely to be re-filed:
- Ranges, transitive-only, dynamic deps, sources, overrides, custom env types and vendored PEP 735 groups are refused: documented.
- Vendored with `installer = "uv"` / `uv-path` is refused, and so are locked envs (uv installer): documented.
- Hosted `vex` with no Hatch env yet attests from the wiring (like a lockfile-only checkout): by design.
- A no-env scan reads the venv `python3` on PATH as the project's env (#2170): put only the `hatch` binary on PATH in the harness.
- The mock needs HEAD on the wheel route (uv) and `/patches/blob/` (agent rollback): harness requirements.
- Hosted rollback rebuilds the requirement from the URL, so spelling isn't byte-exact (`SIX == 1.16.0` → `SIX==1.16.0`): semantically equal.
- Hosted rollback drops a user-preset `allow-direct-references` when no direct reference remains: low severity, logged.
- Hosted project rewrites embed a direct URL in the built wheel's `Requires-Dist`: inherent.
- A pyproject.toml with a UTF-8 BOM isn't loadable by Hatch: invalid input.
- In the sandbox, the system Python's `six` / `toml` show up in scans and vex: a sandbox artifact. Probe with `tomli-w`.
