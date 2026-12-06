[agent] Progress ledger for the scheduled Pipenv bug-hunt routine (label pm:pipenv).

Last run: 2026-12-06 ~18:50Z, main `cd7c5c5` (release v5.2.0), newest Pipenv 2026.12.4 (2026-12-03). Linux only. The pre-compaction history is in the branch history (state/pipenv.md before 2026-11-26).

## Coverage matrix

One row per workflow, one column per mode. SHAs from oldest to newest: `cfc870f` < `7beca2f` < `cd7c5c5` (v5.2.0 + 5 commits).

| Workflow | agent | hosted | vendored |
| --- | --- | --- | --- |
| Common path: scan, lock-only `sync` + fresh `install --deploy`, stale warning + remedy, vex, rollback byte-exact | pass 2026.12.4 `cd7c5c5` (2026-12-06); 2018.11.26 (py3.8) `cd7c5c5`; uv-made `.venv` (LF RECORD) 2026.12.1 `cd7c5c5`; 2026.12.1 `cfc870f`; RECORD rewrite (#2417: in-place row, added-file row, uninstall / force-reinstall, byte-exact rollback) pass 2026.12.1 + 2020.11.15 `7beca2f` | pass 2026.12.4 / 2025.1.3 / 2024.4.1 `cd7c5c5` (2026-12-06); 2018.11.26 / 2023.12.1 / 2026.12.1 `cd7c5c5` (incl. rollback remedy UPSTREAM); 2020.11.15 / 2024.4.1 / 2025.0.4 `7beca2f`; 2022.12.19 `cfc870f` | pass 2026.12.4 `cd7c5c5` (2026-12-06); 2023.12.1 / 2026.12.1 `cd7c5c5`; 2020.11.15 / 2024.4.1 `7beca2f`; 2022.12.19 `cfc870f` |
| Pipenv 2018.11.26 / 11.x common path | pass `045d7ec`–`61cfb9b`; untested this release | 2018.11.26 py3.8 pass `cfc870f`; 11.10.4 blocked 2026-12-02 (no py3.6/3.7 in sandbox, Pipenv 11 cannot create a venv on 3.8) | 2018.11.26 pass `cfc870f`; 7–11 refused (documented) |
| Patch mirror (`--patch-mirror-url`, experimental) | n/a | auth-required mirror pass 2026.12.4 `cd7c5c5` (401 → `redirect_mirror_unverified`, `NETRC` deploy PATCHED; `SOCKET_PATCH_MIRROR_AUTHORIZATION` HEAD clean; vex / list / rollback with the setting); base with a path prefix + trailing slash pass 2026.12.1 `cd7c5c5` (deploy through the mirror, idempotent, list / vex / rollback); a pin on the mirror host outside its base fails closed (`redirect_pin_on_unconfigured_host`) `cd7c5c5`; pass 2026.12.1 `cfc870f`: fresh pin, lock-only `--deploy` PATCHED, idempotent rescan, `redirect_pin_on_unconfigured_host` without the mirror, patch.socket.dev pin moved onto the mirror, rollback byte-exact; no-mirror list/remove/rollback silence is #2272 (commented) | takeover of a mirrored pin with the mirror: pass 2026.12.1 `cfc870f` (revert byte-exact); without it: "user-declared file reference" (#2272 comment) |
| Relock (`pipenv install <other>` keeps the pin, `pipenv lock` drops it, documented) | n/a | pass 2026.12.4 `cd7c5c5`; 2026.12.1 `cfc870f` | pass 2026.12.1 `cfc870f` |
| Mode switch agent → hosted → rollback; hosted ↔ vendored | pass 2026.12.1 `7beca2f` (venv UPSTREAM after rollback); vendored → agent skips by design | pass 2026.12.1 `7beca2f` (lock byte-exact); vendored → hosted pass 2026.12.4 `cd7c5c5` | hosted → vendored → hosted → rollback pass 2026.12.4 `cd7c5c5` (byte-exact, `.socket/` gone) |
| Credential redaction (#2445) in Pipfile.lock-quoted URLs | n/a | pass 2026.12.1 `7beca2f` (scan / list / rollback text + `--json`) | pass 2026.12.1 `7beca2f` |
| `use_pylock` (Pipfile.lock + pylock.toml), `pylock_name`, `resolver_backend = "pure-python"` | n/a | pass 2026.12.1 `cfc870f` (both rewritten, sync / lock-only `--deploy` PATCHED, rollback TOML-equivalent; `pylock.prod.toml` too) | pass 2026.12.1 `cfc870f` (incl. takeover with `pylock_name`) |
| Bazel: stray `MODULE.bazel`; `pip.parse` hub on a `pipenv requirements` export | untested | stray pass `cfc870f`; hub shape pass `7beca2f` (both files rewritten, rollback known `;` spacing) | stray pass `cfc870f`; hub declined `vendor_pypi_bazel_hub`, `SOCKET_NO_BAZEL=1` vendors + clean revert `7beca2f` |
| Named categories (`develop`, `[docs]`, `[tests]`), split versions (#1616) | n/a | `[docs]` pass 2026.12.1 `cfc870f`; split-version stale remedy **fail #2343**; both releases patched **fail #2460** (2023.12.1 / 2026.12.1 `7beca2f`) | split wiring pass `cfc870f`; reinstall remedy **fail #2343**; both releases patched **fail #2460** (exit 1, looping remedy) |
| Out-of-tree venv discovery (WORKON_HOME, IN_PROJECT, `.env`, `.venv` pointer, VIRTUAL_ENV, CUSTOM_VENV_NAME) | `PIPENV_CUSTOM_VENV_NAME` with a space + unicode pass 2026.12.4 `cd7c5c5` (agent + hosted); pass 2026.12.1 `7beca2f` (WORKON_HOME with a space, `.venv` pointer, VIRTUAL_ENV); `.env` IN_PROJECT pass `cfc870f` | stale warning + remedy pass 2026.12.1 `7beca2f` (same three shapes) | n/a |
| requirements.txt sibling / `pipenv requirements` export | n/a | `--hash` export → pip `--require-hashes` / uv PATCHED 2026.12.4 `cd7c5c5`; pass `657fce2` | #981 (`--hash` on 2023.7.9+) closed; pass `657fce2` |
| `--prune` GC, interrupted runs (SIGKILL), concurrent scans | n/a | pass `e76cb9b` | pass `7d3086f` |
| Editable local path package beside the patched dep; `install --ignore-pipfile`, `graph`, `clean`; Pipfile-only remedy | n/a | pass 2026.12.1 `cd7c5c5` | untested |
| Pipfile shorthand markers (`sys_platform = "== 'linux'"` + `or` markers, 2026.12.2+) | n/a | pass 2026.12.4 `cd7c5c5` | untested |
| Vendored `.gitignore` / LFS (#1572), drift warning text (#1608) | n/a | n/a | pass 2026.12.4 `cd7c5c5` |
| `-g` / `install --system` | pass 2018 / 2022 / 2023 / 2026.8 `61cfb9b` | refused exit 2 (documented) | n/a |
| macOS / Windows | probes disabled by maintainers (Linux only) | | |

## Backlog

1. #2460 and #2343: re-verify once fixed (both split releases patched, hosted + vendored + re-run idempotency; the split-version stale + reinstall remedies and the base-site `pipenv requirements` remedy).
2. Pipenv 11.10.4 (`path` form) hosted: needs a py3.6 interpreter (uv has none here; try a container image or a pyenv build).
3. #2272: re-verify for Pipfile.lock once fixed (list / remove / rollback / vex / vendored without the mirror setting should name the mirror host).
4. Vendored: shorthand-marker lock, editable-path shape, `pipenv requirements` export of a vendored lock on 2026.12.4.
5. `pipenv sync --categories` with a tab / newline separated list (2026.12.3) against the named-category remedies.
6. #1050 GC on the #1122 pylock-wired shape; the #1142 named-category-with-packages-left variant; `report` command on a Pipenv project (needs a mock route).
7. Hosted 2022.12.19 re-run on `cd7c5c5`; agent mode on 2025.x.

## Known non-bugs

Full list: `known-non-bugs/pipenv.md` (search it with `git grep`). The ones most likely to be re-filed:
- A warm venv is never reinstalled by `pipenv install` / `sync` / `--deploy`; the stale-install warning and its remedy are the design.
- `pipenv lock` / `update` (and `install <other>` before Pipenv 2024) drop the reference; a re-scan restores it.
- Pipenv 2023+ don't hash-check local wheels: vendored carries `vendor_integrity_unverified`.
- Vendored vex attests from the committed artifact even when a warm venv holds upstream bytes (`vendored_tree_out_of_sync` warning).
- Hosted vex with a stale venv exits 1 "No applied patches…" until the remedy runs.
- Hosted rollback is an upstream restore: pylock.toml comes back TOML-equivalent, not byte-exact (`{ name = … }` spacing, real URLs, sdist line).
- A hosted pin URL with userinfo isn't owned even on the configured patch server (CLI_CONTRACT "Patch hosts": no userinfo).
- From a subdirectory of the project the CLI does not walk up to the Pipfile (docs "CLI scope"); run in the project dir or pass `--cwd`.
- Pipfile.lock `pipfile-spec` < 6 and vendored on Pipenv 7–11 are refused (documented).
- `scan --mode agent` on a vendored project skips the vendored package ("run `socket-patch scan --mode vendored`"): switching is only vendored ↔ hosted.
