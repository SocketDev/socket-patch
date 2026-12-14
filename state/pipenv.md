[agent] Progress ledger for the scheduled Pipenv bug-hunt routine (label pm:pipenv).

Last run: 2026-12-14 ~18:50Z, main `f42e0f8` (release v5.2.0), newest Pipenv 2026.13.1 (2026-12-14). Linux only. The pre-compaction history is in the branch history (state/pipenv.md before 2026-11-26).

## Coverage matrix

One row per workflow, one column per mode. SHAs from oldest to newest: `cfc870f` < `7beca2f` < `cd7c5c5` (v5.2.0 + 5 commits) < `b0a1c72` < `19f77cf` < `c93ae85` < `f42e0f8`.

| Workflow | agent | hosted | vendored |
| --- | --- | --- | --- |
| Common path: scan, lock-only `sync` + fresh `install --deploy`, stale warning + remedy, vex, rollback byte-exact | pass 2026.13.1 `f42e0f8` (2026-12-14); 2026.12.6 `c93ae85` (2026-12-12, incl. #2688 artifact_id spellings: tags, whole file name, all-dashes, `tar-gz`); 2026.12.6 / 2025.0.4 / 2018.11.26 (py3.8) `19f77cf` (2026-12-10); 2026.12.6 `b0a1c72`; 2026.12.4 `cd7c5c5`; uv-made `.venv` (LF RECORD) 2026.12.1 `cd7c5c5`; 2026.12.1 `cfc870f`; RECORD rewrite (#2417: in-place row, added-file row, uninstall / force-reinstall, byte-exact rollback) pass 2026.12.1 + 2020.11.15 `7beca2f` | pass 2026.13.1 `f42e0f8` (2026-12-14, incl. stale remedy); 2026.12.6 / 2022.12.19 (+`[docs]`) `c93ae85` (2026-12-12, incl. stale remedy, #2688 id spellings); 2026.12.6 / 2025.0.4 / 2018.11.26 `19f77cf` (2026-12-10, incl. remedy UPSTREAM 2/2); 2026.12.6 `b0a1c72`; 2026.12.4 / 2025.1.3 / 2024.4.1 `cd7c5c5`; 2018.11.26 / 2023.12.1 / 2026.12.1 `cd7c5c5` (incl. rollback remedy UPSTREAM); 2020.11.15 / 2024.4.1 / 2025.0.4 `7beca2f`; 2022.12.19 `cfc870f` | pass 2026.13.1 `f42e0f8` (2026-12-14); 2026.12.6 / 2022.12.19 (+`[docs]`) / 2018.11.26 (py3.8, warm-venv remedy) `c93ae85` (2026-12-12); 2026.12.6 `19f77cf` (2026-12-10); 2026.12.6 `b0a1c72`; 2026.12.4 / 2023.12.1 / 2026.12.1 `cd7c5c5`; 2020.11.15 / 2024.4.1 `7beca2f`; 2022.12.19 `cfc870f` |
| Pipenv 2018.11.26 / 11.x common path | 2018.11.26 py3.8 pass `19f77cf` (2026-12-10) | 2018.11.26 py3.8 pass `cfc870f`; 11.10.4 blocked 2026-12-02 (no py3.6/3.7 in sandbox, Pipenv 11 cannot create a venv on 3.8) | 2018.11.26 pass `cfc870f`; 7–11 refused (documented) |
| Patch mirror (`--patch-mirror-url`, experimental) | n/a | auth-required mirror pass 2026.12.4 `cd7c5c5` (401 → `redirect_mirror_unverified`, `NETRC` deploy PATCHED; `SOCKET_PATCH_MIRROR_AUTHORIZATION` HEAD clean; vex / list / rollback with the setting); base with a path prefix + trailing slash pass 2026.12.1 `cd7c5c5` (deploy through the mirror, idempotent, list / vex / rollback); a pin on the mirror host outside its base fails closed (`redirect_pin_on_unconfigured_host`) `cd7c5c5`; pass 2026.12.1 `cfc870f`: fresh pin, lock-only `--deploy` PATCHED, idempotent rescan, `redirect_pin_on_unconfigured_host` without the mirror, patch.socket.dev pin moved onto the mirror, rollback byte-exact; no-mirror list/remove/rollback silence is #2272 (commented) | takeover of a mirrored pin with the mirror: pass 2026.12.1 `cfc870f` (revert byte-exact); without it: "user-declared file reference" (#2272 comment) |
| Relock (`pipenv install <other>` keeps the pin, `pipenv lock` drops it, documented) | n/a | pass 2026.12.4 `cd7c5c5`; 2026.12.1 `cfc870f` | pass 2026.12.1 `cfc870f` |
| Mode switch agent → hosted → rollback; hosted ↔ vendored; agent → vendored (#2289 fix) | pass 2026.12.1 `7beca2f` (venv UPSTREAM after rollback); vendored → agent skips by design; agent → vendored pass 2026.12.6 `b0a1c72` (also over a hand-edited installed six.py: the artifact is clean, deploy PATCHED, `vendor --check` 0, revert byte-exact; an empty `manifest.json` + blobs stay behind) | pass 2026.12.1 `7beca2f` (lock byte-exact); vendored → hosted pass 2026.12.4 `cd7c5c5` | hosted → vendored → hosted → rollback pass 2026.12.4 `cd7c5c5` (byte-exact, `.socket/` gone) |
| Credential redaction (#2445) in Pipfile.lock-quoted URLs | n/a | pass 2026.12.1 `7beca2f` (scan / list / rollback text + `--json`) | pass 2026.12.1 `7beca2f` |
| `use_pylock` (Pipfile.lock + pylock.toml), `pylock_name`, `resolver_backend = "pure-python"` | n/a | pass 2026.13.1 `f42e0f8` (both rewritten, `--deploy` PATCHED); pylock-only refusal reason false on 2026.10+ (archive installed, hash unchecked) **fail #2825**; pass 2026.12.6 `b0a1c72` (both rewritten, `--deploy` and a pylock-only `sync` PATCHED, vex); a one-package lock's rollback is the documented sole-sibling refusal (#804/#410, same on v5.2.0 and 2026.12.1); pass 2026.12.1 `cfc870f` (rollback TOML-equivalent with a sibling; `pylock.prod.toml` too) | pass 2026.12.1 `cfc870f` (incl. takeover with `pylock_name`) |
| Bazel: stray `MODULE.bazel`; `pip.parse` hub on a `pipenv requirements` export | untested | stray pass `cfc870f`; hub shape pass `7beca2f` (both files rewritten, rollback known `;` spacing) | stray pass `cfc870f`; hub declined `vendor_pypi_bazel_hub`, `SOCKET_NO_BAZEL=1` vendors + clean revert `7beca2f` |
| Named categories (`develop`, `[docs]`, `[tests]`), split versions (#1616) | n/a | `[docs]` pass 2026.12.1 `cfc870f`; split-version stale remedy **fail #2343**; both releases patched **fail #2460** (2023.12.1 / 2026.12.1 `7beca2f`) | split wiring pass `cfc870f`; reinstall remedy **fail #2343**; both releases patched **fail #2460** (exit 1, looping remedy) |
| Out-of-tree venv discovery (WORKON_HOME, IN_PROJECT, `.env`, `.venv` pointer, VIRTUAL_ENV, CUSTOM_VENV_NAME) | `PIPENV_CUSTOM_VENV_NAME` with a space + unicode pass 2026.12.4 `cd7c5c5` (agent + hosted); pass 2026.12.1 `7beca2f` (WORKON_HOME with a space, `.venv` pointer, VIRTUAL_ENV); `.env` IN_PROJECT pass `cfc870f` | stale warning + remedy pass 2026.12.1 `7beca2f` (same three shapes) | n/a |
| requirements.txt sibling / `pipenv requirements` export | n/a | `--hash` export → pip `--require-hashes` / uv PATCHED 2026.12.4 `cd7c5c5`; pass `657fce2` | #981 (`--hash` on 2023.7.9+) closed; pass `657fce2` |
| `--prune` GC, interrupted runs (SIGKILL), concurrent scans | stale-record skip pass `19f77cf` (2026-12-10) for a `[dev-packages]`-only pin and a pylock-only checkout; superseded record (agent A, hosted B of one release: apply / `--offline` without A's blobs / `--check` / vex / rollback) pass, also through a patch mirror; stale-record skip (#2515) pass 2026.12.6 `b0a1c72`: `patch_stale` exit 0 after relock + sync to 1.15.0, `scan --prune` (report-only) drops it; a record whose release only a named category (`[docs]`) pins is NOT stale (`resolved by the project lockfile`); IN_PROJECT switch leaves the old WORKON_HOME venv patched with no record (orphan venv, not filed) | pass `e76cb9b` | pass `7d3086f` |
| Editable local path package beside the patched dep; `install --ignore-pipfile`, `graph`, `clean`, `upgrade`; Pipfile-only remedy; non-normalized Pipfile name (`Six`) | n/a | pass 2026.12.1 `cd7c5c5`; `pipenv upgrade idna==3.8` keeps the pin, `Six` + `requirements --from-pipfile` + rollback pass 2026.12.6 `b0a1c72` | editable + shorthand markers + plain `pipenv requirements` export → pip PATCHED, `--hash` warning still accurate, revert byte-exact 2026.12.6 `b0a1c72` |
| `get` by name / GHSA / uuid / purl, `get --save-only` + `apply` (venv synced; a lock-only `get <name>` is documented installed-only) | pass 2026.12.6 `c93ae85` (2026-12-12) | pass 2026.12.6 `c93ae85` | pass 2026.12.6 `c93ae85` |
| Git-ref sibling beside the patched dep; the patched dep itself as a git ref (refused) | n/a | pass 2026.12.6 `c93ae85` | pass 2026.12.6 `c93ae85` |
| Pipfile shorthand markers (`sys_platform = "== 'linux'"` + `or` markers, 2026.12.2+); pipenv#6856 per-category `sys_platform` entries (2026.13) | n/a | pass 2026.12.4 `cd7c5c5`; #6856 shape pass 2026.13.1 `f42e0f8` | pass 2026.12.6 `b0a1c72` |
| Vendored `.gitignore` / LFS (#1572), drift warning text (#1608) | n/a | n/a | pass 2026.12.4 `cd7c5c5` |
| `-g` / `install --system` | pass 2018 / 2022 / 2023 / 2026.8 `61cfb9b` | refused exit 2 (documented) | n/a |
| macOS / Windows | probes disabled by maintainers (Linux only) | | |

## Backlog

1. #2825: re-verify once fixed (pylock-only refusal reason for hosted / vendored / vex on 2026.9 vs 2026.10+; vendored `vendor --check` remedy).
2. #2460 and #2343 (still open; no rewriter or remedy commit by `f42e0f8`): re-verify once fixed (both split releases patched, hosted + vendored + re-run idempotency; the split-version stale + reinstall remedies and the base-site `pipenv requirements` remedy).
3. Agent variant selection with two wheel records of one release (a compiled package, e.g. two platform wheels + sdist) on a Pipenv venv, after #2688.
4. Superseded record with an apply that runs without the mirror setting (CI env missing `SOCKET_PATCH_MIRROR_URL`): confirm the failure names the setting.
5. Pipenv 2026.13 changes: `pylock_name` preference when reading (2026.13.0), custom indexes from pylock (#6880), `./pkg` local sub-dependency beside the patched dep.
6. Pipenv 11.10.4 (`path` form) hosted: needs a py3.6 interpreter (uv offers none here; try a pyenv build).
7. #2272: re-verify for Pipfile.lock once fixed (list / remove / rollback / vex / vendored without the mirror setting should name the mirror host).
8. #1050 GC on the #1122 pylock-wired shape; the #1142 named-category-with-packages-left variant; `report` command on a Pipenv project (needs a mock route).
9. Agent on 2022.12.19 / 2023.12.1 on current main (last agent cells: 2026 / 2025 / 2018).

## Known non-bugs

Full list: `known-non-bugs/pipenv.md` (search it with `git grep`). The ones most likely to be re-filed:
- A warm venv is never reinstalled by `pipenv install` / `sync` / `--deploy`; the stale-install warning and its remedy are the design.
- `pipenv lock` / `update` (and `install <other>` before Pipenv 2024) drop the reference; a re-scan restores it.
- Pipenv 2023+ don't hash-check local wheels: vendored carries `vendor_integrity_unverified`.
- Vendored vex attests from the committed artifact even when a warm venv holds upstream bytes (`vendored_tree_out_of_sync` warning).
- Hosted vex with a stale venv exits 1 "No applied patches…" until the remedy runs.
- Hosted rollback is an upstream restore: pylock.toml comes back TOML-equivalent, not byte-exact (`{ name = … }` spacing, real URLs, sdist line).
- A hosted pin URL with userinfo isn't owned even on the configured patch server (CLI_CONTRACT "Patch hosts": no userinfo).
- Hosted rollback of a `use_pylock` project whose pylock.toml holds only the patched package is refused ("no sibling registry package…"): the documented sole-sibling limitation (#804 / #410).
- `get <name>` on a lock-only checkout (no venv) is "No packages found": a name resolves only among installed packages (documented).
- `scan --mode agent` on a vendored project skips the vendored package ("run `socket-patch scan --mode vendored`"): switching is only vendored ↔ hosted.
