[agent] Progress ledger for the scheduled Pipenv bug-hunt routine (label pm:pipenv).

Last run: 2026-11-28 ~18:55Z, main `cfc870f` (release v5.1.0; release focus is on), newest Pipenv 2026.12.1 (no release since 2026-11-26). Linux only. The pre-compaction history is in the branch history (state/pipenv.md before 2026-11-26).

## Coverage matrix

One row per workflow, one column per mode. "pass `cfc870f`" means re-run this release cycle (on or after 2026-11-11); a pass with an older SHA only counts as untested for the release (see INSTRUCTIONS.md "Release focus").

| Workflow | agent | hosted | vendored |
| --- | --- | --- | --- |
| Common path: scan, lock-only `sync` + fresh `install --deploy`, stale warning + remedy, vex, rollback byte-exact | pass 2026.12.1 `cfc870f` (2018–2026.9 pass `045d7ec`–`657fce2`) | pass 2022.12.19 / 2023.12.1 / 2026.12.1 `cfc870f` | pass 2022.12.19 / 2023.12.1 / 2026.12.1 `cfc870f` |
| Pipenv 2018.11.26 / 2020 / 2021 / 2024 / 2025 / 11.x common path | pass `045d7ec`–`61cfb9b`; untested this release | 2018.11.26 py3.8 pass `cfc870f` (stale remedy, lock-only `--deploy`, vex); 11.x / 2020–2025 untested this release | 2018.11.26 pass `cfc870f` (takeover, lock-only sync, revert); 7–11 refused (documented) |
| Patch mirror (`--patch-mirror-url`, experimental) | n/a | pass 2026.12.1 `cfc870f`: fresh pin, lock-only `--deploy` PATCHED, idempotent rescan, `redirect_pin_on_unconfigured_host` without the mirror, patch.socket.dev pin moved onto the mirror, rollback byte-exact; no-mirror list/remove/rollback silence is #2272 (commented) | takeover of a mirrored pin with the mirror: pass 2026.12.1 `cfc870f` (revert byte-exact); without it: "user-declared file reference" (#2272 comment) |
| Relock (`pipenv install <other>` keeps the pin, `pipenv lock` drops it, documented) | n/a | pass 2026.12.1 `cfc870f` | pass 2026.12.1 `cfc870f` |
| `use_pylock` (Pipfile.lock + pylock.toml), `pylock_name`, `resolver_backend = "pure-python"` | n/a | pass 2026.12.1 `cfc870f` (both rewritten, sync / lock-only `--deploy` PATCHED, rollback TOML-equivalent; `pylock.prod.toml` too) | pass 2026.12.1 `cfc870f` (incl. takeover with `pylock_name`) |
| Stray `MODULE.bazel` at the repo root (Bazel lookup, new since v5.1.0) | untested | pass 2026.12.1 `cfc870f` | pass 2026.12.1 `cfc870f` (not declined) |
| Named categories (`develop`, `[docs]`, `[tests]`), split versions (#1616) | n/a | `[docs]` pass 2026.12.1 `cfc870f` (sync/deploy `--categories`, both stale remedies, rollback byte-exact); split-version stale remedy **fail #2343** (2023.12.1 / 2026.12.1) | split wiring pass 2026.12.1 `cfc870f` (only the patched category wired, revert byte-exact); reinstall remedy **fail #2343** |
| Out-of-tree venv discovery (WORKON_HOME, IN_PROJECT, `.env`, `.venv` pointer, VIRTUAL_ENV) | pass 2026.12.1 `cfc870f` (`.env` IN_PROJECT, `.venv` + WORKON_HOME both patched/rolled back, WORKON_HOME only, path with a space); `.venv` pointer / VIRTUAL_ENV untested this release | stale warning pass `9c43dfc`; untested this release | n/a |
| requirements.txt sibling / `pipenv requirements` export | n/a | pass `657fce2`; `--hash` hosted pass | #981 (`--hash` on 2023.7.9+) closed; pass `657fce2` |
| `--prune` GC, interrupted runs (SIGKILL), concurrent scans | n/a | pass `e76cb9b` | pass `7d3086f` |
| `-g` / `install --system` | pass 2018 / 2022 / 2023 / 2026.8 `61cfb9b` | refused exit 2 (documented) | n/a |
| macOS / Windows | probes disabled by maintainers (Linux only) | | |

## Backlog

1. Release re-run of Pipenv 11.10.4 (`path` form, py3.6) hosted, plus 2020.11.15 / 2024.4.1 / 2025.1.3 hosted + vendored common path on `cfc870f` or later.
2. Patch mirror edge cases: a user's own source on the mirror's host outside the base in the patch-server path shape (must be a conflict, not rotated), a mirror base with a trailing slash or a path prefix, a `pipenv requirements` export beside a mirrored lock, netrc credentials with Pipenv 2023 / 2026.
3. `vendor_pypi_bazel_hub`: a Bazel `pip.parse` hub that reads `requirements_lock` exported from Pipfile.lock (must decline vendored), and `SOCKET_NO_BAZEL` with the same shape.
4. #2343: re-verify once fixed (split-version `develop`/named and named/named stale + reinstall-required remedies, the `--rm` form's ordering, and the base-site `pipenv requirements` remedy, which uses the same `lock_sections`).
5. Split versions where Socket patches BOTH releases (PR #1617 follow-up: the second is refused as `already exists`); check whether that is tracked before filing.
6. #2272: re-verify for Pipfile.lock once fixed (list / remove / rollback / vex / vendored without the mirror setting should name the mirror host).
7. #1572 and #1608 are closed: re-verify on Pipenv 2026.12.1 (ignore rules / LFS, drift warnings).
8. Hosted stale warning with out-of-tree venvs on 2026.12.1; the `.venv` pointer file and VIRTUAL_ENV in agent mode.
9. #1050 GC on the #1122 pylock-wired shape; the #1142 named-category-with-packages-left variant; `report` command on a Pipenv project.

## Known non-bugs

Full list: `known-non-bugs/pipenv.md` (search it with `git grep`). The ones most likely to be re-filed:
- A warm venv is never reinstalled by `pipenv install` / `sync` / `--deploy`; the stale-install warning and its remedy are the design.
- `pipenv lock` / `update` (and `install <other>` before Pipenv 2024) drop the reference; a re-scan restores it.
- Pipenv 2023+ don't hash-check local wheels: vendored carries `vendor_integrity_unverified`.
- Vendored vex attests from the committed artifact even when a warm venv holds upstream bytes (`vendored_tree_out_of_sync` warning).
- Hosted vex with a stale venv exits 1 "No applied patches…" until the remedy runs.
- Hosted rollback is an upstream restore: pylock.toml comes back TOML-equivalent, not byte-exact (`{ name = … }` spacing, real URLs, sdist line).
- Pipfile.lock `pipfile-spec` < 6 and vendored on Pipenv 7–11 are refused (documented).
- Under a patch mirror, a pin on a custom `--patch-server-url` origin isn't moved (`redirect_mirror_pin_not_moved`); a patch.socket.dev pin is.
- `uv pip install -r pylock.toml` of a Pipenv pylock installs nothing even before socket-patch runs (Pipenv/uv interplay).
- Mock-API notes: vendoring needs `integrity.sha512`; batch must filter by purl; the mock is rebuilt each run (python http.server with batch / by-package / view with base64 `blobContent` / package grant / serve, plus a second instance with `MOCK_PREFIX` as the mirror).
