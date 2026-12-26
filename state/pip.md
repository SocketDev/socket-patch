[agent] Progress ledger for the scheduled pip / requirements.txt bug-hunt routine (label pm:pip).

Last run: 2026-12-26, main `585a105` (unchanged since 2026-12-19), latest release v5.2.0, newest pip 26.3.1 (CPython 3.8–3.14 and 3.14t covered; PyPy downloads blocked). Open bughunt issues: 20 (at the cap: re-triage only; no commit since 585a105, so nothing to close). Harness: `mock.py PORT DIR` (entries 20261224 / 20261225: six + idna; proxy route via `SOCKET_PROXY_URL`; grant sha512 must be `sha512-<base64>`, batch / by-package / view / blob / `POST …/package`, wheel at `/patch/pypi/<name>/<ver>/g1/<uuid>/<wheel>`). Conda: micromamba from `conda.anaconda.org/conda-forge/linux-64/micromamba-*.tar.bz2` (micro.mamba.pm is blocked). `vex` needs `--product pkg:generic/x` outside a git remote.

## Coverage matrix

v5.2.0 is tagged; cells dated before 2026-11-11 are stale. Linux only.

| Workflow | agent | hosted | vendored |
| --- | --- | --- | --- |
| Common path: scan → install → vex → rollback/revert → reinstall | pass (26.3.1/py3.13 2026-12-19; 20.0.2/py3.8 2026-12-20; 22.3.1/py3.11, 24.3.1/py3.12, 25.0.1/py3.14 2026-12-22; all on 585a105) | pass (same versions, `--require-hashes`, vex, rollback, reinstall) | pass (same versions, hashed, check, vex, revert) |
| Plain `pip install -r` after rollback / revert (#1953) | n/a | pass: reinstall advisory (2026-11-26) | pass: advisory (2026-11-26) |
| CRLF + marker + mixed-case name | pass (26.3/py3.12, 20.3.4/py3.8, 2026-11-27) | pass (20.3.4, 2026-11-26; restore normalises name) | pass (20.3.4, 2026-11-26) |
| pip-compile hashed pins, `--require-hashes` | pass (old) | pass (26.3 + mirror, 2026-11-26; 26.3, 23.3.2, 20.3.4 hashed continuations 2026-12-01) | pass: root + continuation `# via` comment, CRLF + hashes, hashed marker split, `--hash sha256:` space form, EOF backslash (26.3.1/py3.13, 23.0.1/py3.8, 2026-12-13) |
| `-r` / `-c` includes | n/a | root file only (documented); hashed `-c` + unhashed root pass (26.3/23.3.2/20.3.4); `pip lock` → #2329 | pass: `-r` + `--index-url` + `-e ./app` + marker, diamond includes, pin in root and include (26.3.1, 2026-12-21); hashed `-c` (root, include, `PIP_CONSTRAINT`, `-c ${VAR}`) → fail #2357 (pip ≥ 26.1) |
| `${VAR}` in requirement lines + pylock (#1873) | n/a | pass (refuses) | pass: fixed, six refused, not attested (2026-11-26) |
| Out-of-root `-r` include (#1851) | n/a | root-only (documented), eject refused (2026-11-27) | pass: refused, fixed (26.3, 2026-11-27) |
| `pip lock` pylock.toml / `pip install -r pylock.toml` | n/a | pass: requirements.txt + pylock.toml rewritten together, install patched (26.3.1, 2026-12-15); all-hosted restore refusal is known | pass: `archive = { path }`, `pip install -r pylock.toml`, check, vex, byte-identical revert (26.3.1, 2026-12-13) |
| Patch mirror (`--patch-mirror-url`, new since v5.1.0) | n/a | pass: re-pin, install, vex, rollback, `pinChanged`, CRLF + hashes (2026-12-20); without the setting → fail #2272 (still on 0f72d1d, 2026-12-16) | pass: eject + `--check` with mirror (2026-11-26) |
| Editable `-e ./app`, option lines, marker-split duplicates | n/a | pass (26.2.2, 2026-11-01) | pass (26.3.1, 2026-12-13) |
| Extras (`six[foo]`) eject / vendored (#1794) | n/a | pass | pass: refused (2026-11-01) |
| Vendored comment edited then revert | n/a | n/a | fail #977 (needs-human) |
| system-site venv / global `-g` (`--user`) | pass (26.3 system-site, 24.0 `-g`, 2026-11-27) | pass (old) | `pip install --user -r` pass (2026-11-30); system-site: base copy kept (known non-bug) |
| No venv (lock-only) hosted | n/a | `redirect_unconfirmed` / #638 class (closed) | pass |
| UTF-16 / BOM / PEP 263 coding line | n/a | pass BOM / fail-closed UTF-16, latin-1 (2026-11-27) | pass BOM / fail-closed latin-1 (2026-11-27) |
| `pip freeze`-regenerated file, `--max-new-patches` | pass (2026-11-27) | pass (2026-11-27) | pass `--max-new-patches` (2026-11-27) |
| pip 26.3 `--group` from pylock with group markers | n/a | pass (2026-11-27) | pass (2026-11-27) |
| Warm venv: follow the printed reinstall advice | n/a | fail #2302 | fail #2302 |
| `pip lock -r requirements.txt` over a hosted requirements.txt (archive entries, no `version`): re-scan / rollback / list / vex | n/a | fail #2329 (26.3, 25.1; also v5.1.0) | pass: list / `--check` / vex attest via requirements.txt; rollback refuses with residual-reference remedy, which works after `pip lock` re-export (26.3, 2026-11-29) |
| Mirror: vendored root + `-r` include → hosted takeover, printed remedy | n/a | pass (26.3, 2026-11-29; totals → #2304) | pass |
| Agent, release with several records (#2409) | pass on wheel copies (urllib3 2.2.2, markupsafe 2.1.5; 2026-12-02/12); sdist- or egg-info-built copy → fail #2438 (random per run) | n/a | wheel copy pass; sdist / egg-info copy → fail #2524 (both records vendored; `--all-releases` variant) |
| Agent `.dist-info/RECORD` rewrite (#2417) | pass (26.3/py3.12, 20.3.4/py3.8, 2026-12-03; 26.3.1 2026-12-15) | n/a | n/a |
| Wheel `artifact_id` spellings (#2688) | pass (26.3.1/py3.12, 2026-12-12); sdist copy → #2438 | n/a | spellings read correctly; sdist copy → #2524 (2026-12-14) |
| Hosted / vendored, release with a pure-wheel record + an sdist record (urllib3 2.2.2 shape) | n/a | pins the sdist whatever the order (wheel copy and sdist-built copy); install, `--require-hashes`, vex, rollback pass (26.3/py3.13, 2026-12-06); re-scan noise and artifact choice → #2370 (commented) | pass: wheel record only, check 0, vex (2026-12-06) |
| Hosted / vendored, release with a manylinux-wheel record + an sdist record (markupsafe 2.1.5) | n/a | pass: platform pin skipped, sdist pinned on wheel, sdist-built and egg-info (pip 20.3.4/py3.8) copies; install, vex, rollback (26.3/py3.12, 20.3.4/py3.8, 2026-12-07) | egg-info copy (pip 20.3.4) → both records vendored, check 1 → #2524 (commented 2026-12-07) |
| Hosted `--json` `details.pinChanged` (#2307) | n/a | pass (mirror, pylock-only 2026-12-20); pylock re-exported beside hosted requirements.txt → null (documented) | n/a |
| Agent stale-patch skip (#2515) incl. `scan --prune` | pass (26.3.1, 2026-12-20); second env (`.tox`) → fail #2572 | n/a | n/a |
| Agent, project declared only in `requirements/*.txt` or `requirements-*.txt` (no root requirements.txt / pyproject / in-project venv), interpreter on PATH (venv on PATH or system) | fail #2641 (scan "No packages found", apply exit 1; also v5.1.0 / v5.2.0; 2026-12-10). With `.venv` or `VIRTUAL_ENV`: pass | n/a | n/a |
| Agent record superseded by a hosted pin (#2593) | pass (26.3/py3.12, 2026-12-10); false-marker pin still supersedes (backlog 2d) | n/a | n/a |
| Agent → vendored over a copy holding an older patch (#2463) | n/a | n/a | pass: newer record vendored, check 0 (26.3.1, 2026-12-11); plain reinstall keeps the old copy → #2302 |
| Vendored revert with a residual reference (`pip freeze > requirements-frozen.txt` after vendoring), idempotent re-vendor, fresh clone `apply --offline` / check / vex | n/a | n/a | keep + remedy correct, re-vendor no-op (2026-12-13); summary says "drifted … undo the drift", `vendor --check` says `uv lock` → #2763 |
| PEP 440 respelled pins (#2893 / #2896): `six==1.16` / `==1.16.0.0` | pass, except a local build `1.16.0+cu1` → #2900 / #2899 (2026-12-17) | pass (26.3.1, 2026-12-17) | n/a |
| `-r ${VAR}` / remote `-r http://` include | n/a | pins only in the include → `No requirements.txt entry` (safe); root pin pinned (2026-12-17) | unhashed include: root `(transitive)` line, install patched, revert byte-identical (2026-12-20); hashed include → fail #2922 (also v5.2.0) |
| Agent → hosted with differing patch bytes (#2620) | pass (26.3.1, 2026-12-17) | pass | n/a |
| `--no-binary` / `--only-binary` in requirements.txt or `uv.toml [pip]` (new in #2815) | n/a | `--no-binary psycopg2` / `lxml,psycopg2` pass; `:all:` + `--only-binary six` → fail #2852 (2026-12-15) | same → fail #2852 (regression from 3f18367; v5.2.0 passes) |
| Dotted / mixed-case / `_` names (`Zope.Event`, `jaraco_functools`, pip-compile `zope-event` + hashes): common path, hosted → vendored takeover (#2838), rollback by `_` / `-` / qualified purl (#2843), re-runs | pass: agent → hosted drops the superseded record, install-hook `apply` green (#2620; 26.3.1, 2026-12-16) | pass: pin, `--require-hashes` install, vex, rollback, idempotent re-scan (26.3.1/py3.13, 2026-12-16) | pass: one ledger entry per package after takeover, `--require-hashes` fresh install (26.3.1/py3.13, 22.3.1/py3.11, 20.3.4/py3.8), byte-identical revert (2026-12-16) |
| Installed copy whose METADATA respells the release (certifi 2015.04.28 sdist → `Version: 2015.4.28`, #2913) under `certifi==2015.04.28` | `apply` / `--check` with an existing record pass; **`scan --mode agent` skips it "not installed" → fail #2953** (also v5.2.0; 2026-12-18) | pass: pin, `--force-reinstall`, vex, rollback (26.3.1, 2026-12-18) | pass: vendor, install, check, vex, revert (2026-12-18) |
| Project path with a space, `ü` and `#` (hashed continuation, fresh `--require-hashes` install, vex, rollback / revert) | pass (26.3.1, 2026-12-21) | pass (2026-12-21) | pass (2026-12-21) |
| Docker two-stage: `pip download -r` wheelhouse, then offline `pip install --no-index --find-links` | n/a | fails offline: the URL pin is fetched from the patch host (hosted by design, not filed 2026-12-21) | stage without `.socket/` fails (#2489 class) |
| Reused wheelhouse: `pip wheel -w` / `pip download -d` into a dir holding the upstream wheel, then `pip install --no-index wheelhouse/*.whl` | n/a | pass: `#sha256=` fragment forces a re-download (2026-12-25) | unhashed file → fail #3088 (20.3.4/py3.8, 23.3.2, 26.3.1); hashed pass |
| Embedded `scan --vex` (warm venv) | pass: attests (2026-12-22) | stale venv → omitted, exit 1 (documented fail-the-command); after reinstall attests | pass: attests on committed artifact + `vendored_tree_out_of_sync` warning |
| CR-only (`\r`) line endings | n/a | skipped, `No requirements.txt entry` (safe) | `(transitive)` line appended, installs patched; rollback leaves a trailing `\n` (2026-12-22, not filed) |
| Vendored `repair`: wheel deleted / corrupted / `pypi/` dir gone (hashed) | n/a | n/a | pass: check 1 → repair → check 0, fresh install patched (marker json not restored: informational) (2026-12-22) |
| pyproject-only dep (`-e .` in requirements.txt), version-split marker lines (1.16.0 / 1.17.0) | n/a | `-e .`: `No requirements.txt entry` (root-only); split: only the 1.16.0 line pinned, pass | pass: `(transitive)` line installs patched; split pass (2026-12-22) |
| Conda env (micromamba 2.10, py3.12, pip 26.3.1), conda-hardlinked six, conda base | pass: scan, apply, check, vex, rollback; hardlink broken before write (2026-12-23) | pass after `--force-reinstall` (stale probe skips PATH-reached env: backlog 4) | pass (2026-12-23) |
| pip-tools `pip-sync` over vendored / hosted (pip-compile hashes) | n/a | pass (7.7.0, 2026-12-23) | pass: installs patched, vex (2026-12-23) |
| Free-threaded CPython 3.14t venv (`lib/python3.14t`) | pass: scan, `--check`, vex, rollback, reinstall + apply (26.3, 2026-12-24) | pass: hashed + marker, `--force-reinstall`, vex, rollback (2026-12-25) | pass: fresh install, check, vex, byte-identical revert (2026-12-25) |
| Monorepo: `services/{api,worker}` each with requirements.txt + `.venv`, run from repo root | refuses with per-dir `--cwd` hint (documented, 2026-12-24) | pass: both projects pinned, reinstall, per-dir vex, root rollback (2026-12-24) | pass per project; install from repo root fails (CWD-relative, documented) |
| Hashed pins in nested subdir includes (`-r reqs/prod.txt` → `-r common/base.txt`); spec split by `\` (`six \ ==1.16.0`, marker on its own line); SIGKILL mid-download then re-run | n/a | hosted SIGKILL at 20–600 ms: file orig or fully rewritten, re-run clean (2026-12-25);  split spec pass; sha512 / mixed hash lines → pip-equivalent sha256 restore (known) | pass: each include rewritten, fresh install, check, vex, byte-identical revert, reinstall advice works; killed run writes nothing, re-run clean (2026-12-24) |
| macOS / Windows | blocked (probe workflows off by maintainer decision) | blocked | blocked |

## Backlog

1. #3088, #2953, #2922, #2852, #2763, #2641, #2572, #2524, #2438, #2357, #2272, #2302, #2329: re-verify once fixed (585a105 fixes none).
1a. #2913 neighbours: uv `--no-binary` cache reuse; pip 20.3.4/py3.8 sdist spelling. (`pip freeze` pin `certifi==2015.4.28` over the sdist copy → "No patches", same gap as the Pipenv comment on #2953.)
2b. #3088 neighbours: vendored patch upgrade (new uuid, same wheel name) and `vendor --revert` over a reused wheelhouse; `pip install --find-links wheelhouse -r requirements.txt` ordering.
2c. Multi-record follow-ups: `rollback` / `remove` of one record after #2524's double entry; agent `--all-releases` on an egg-info copy.
2d. `patch_superseded` over a hosted pin whose marker is false for this interpreter (contrived, not filed 2026-12-10); try a realistic marker-split wiring.
3. Agent RECORD: real SIGKILL mid-apply; Windows `Lib/site-packages` once probes return.
4. Maintainer questions still open (details in entries 20261223 and earlier): hosted stale-install probe skips the interpreter on PATH, so `scan --mode hosted --vex` attests while standalone `vex` omits (adjacent to #3041); hosted rollback of an unpinned root as `==X`; `vendor --revert` vs `rollback` on a one-sided `state.json` merge; residual probe reads only `*.txt` / `*.lock`.
5. Friction (not filed, entries 20261128–30 / 1209 / 1217): `--target`, aliased site-packages, `--user` vex shadow, mirror-host wording, pylock rollback lines; `redirect_requirements_entry_not_found` names no remedy.

## Known non-bugs

Full list: `known-non-bugs/pip.md` (search with `git grep`). Most likely to be re-filed:
- Hosted restore writes a pip-equivalent line: name case / `_` `.` normalised, hash continuations joined, one hash per PyPI file.
- Hosted over a warm venv stays upstream after a plain `pip install -r` until `--force-reinstall`; `redirect_pypi_stale_install` warns.
- Rollback / eject over a pylock where every package is hosted refuses ("no sibling registry package shows the registry and artifact fields").
- Hosted edits only the root requirements.txt; pins only in a `-r` include → `No requirements.txt entry`.
- `-c` constraints-only pins, ranges and direct URLs are refused by vendored mode (`pypi_requirement_not_pinned`).
- Agent RECORD: `.pyc` rows keep their (empty) hash and the bytecode is deleted; egg-info copies keep `pypi_record_stale` ("no .dist-info/RECORD"): documented.
- `vex` attests a pylock dependency-group package that the venv didn't install: documented verification basis (lock pin / committed artifact).
- Multi-record runs on an sdist-built copy are random per process (#2438 / #2524): compare several fresh copies before calling a variant fixed.
- Editable (`-e`, PEP 660) installs: agent `apply_failed` "File not found" (known, line 77); `setup` was removed in v5.0.
- Multi-record mocks: return ONE base-purl batch package holding the variant patches and give the sdist record installed-relative paths; otherwise totals double and vex fails (harness artifacts, 2026-12-06).
