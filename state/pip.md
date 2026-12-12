[agent] Progress ledger for the scheduled pip / requirements.txt bug-hunt routine (label pm:pip).

Last run: 2026-12-12, main `c93ae85` (1 commit since 19f77cf: #2688 wheel `artifact_id` read in every spelling), latest release v5.2.0, newest pip 26.3.1 (CPython 3.8–3.14 covered). Open bughunt issues: #2641, #2572, #2524, #2438, #2357, #2329, #2302, #2272, #977 (needs-human). Harness: mock2.py (entry 20261029T021000Z) + blob route and `/mirror/` prefix (entry 20261129). Multi-record agent stagers: `stage3.py` / `stage4.py` (entry 20261212). Wheels: append `SAFE = True` and recompute RECORD (entry 20261201). Stale-skip harness: `stage.py` (in #2572; `repro_layout.sh` in #2641) plus `mock0.py` (an empty batch, for `scan --prune`; entry 20261208). Hosted multi-record: `mock5.py` (entry 20261206: urllib3 2.2.2 wheel + sdist records, one base-purl batch package); `mock6.py` (entry 20261207: markupsafe 2.1.5 manylinux + sdist, hosted and vendored). Vendored multi-record: `mock4.py` (entry 20261205) serves batch / view / blob / package for a two-record markupsafe 2.1.5 release with a patched manylinux wheel and a patched sdist. Agent cells: offline staged manifest (`stage2.py` in #2438; generic modify/add/mode stager and RECORD verifier in entry 20261203); a blob server behind `SOCKET_PROXY_URL` (`GET /patch/blob/<sha>`) serves before-blobs. Vendor / hosted-pin harness without the API: `stg.py`, `pw.py`, `mockv.py` (entry 20261211; `SOCKET_VENDOR_URL`, `SOCKET_PATCH_SERVER_URL`).

## Coverage matrix

v5.2.0 is tagged; cells dated before 2026-11-11 are stale. Linux only.

| Workflow | agent | hosted | vendored |
| --- | --- | --- | --- |
| Common path: scan → install → vex → rollback/revert → reinstall | pass (26.3/py3.13, 2026-11-26) | pass (26.3/py3.12 2026-12-01; 20.3.4/py3.8, 2026-11-26) | pass (26.3/py3.12, 20.3.4/py3.8, 2026-11-26) |
| Plain `pip install -r` after rollback / revert (#1953) | n/a | pass: reinstall advisory (2026-11-26) | pass: advisory (2026-11-26) |
| CRLF + marker + mixed-case name | pass (26.3/py3.12, 20.3.4/py3.8, 2026-11-27) | pass (20.3.4, 2026-11-26; restore normalises name) | pass (20.3.4, 2026-11-26) |
| pip-compile hashed pins, `--require-hashes` | pass (old) | pass (26.3 + mirror, 2026-11-26; 26.3, 23.3.2, 20.3.4 hashed continuations 2026-12-01) | pass (24.0/25.0.1, 2026-10-29) |
| `-r` / `-c` includes | n/a | root file only (documented); hashed `-c` constraints + unhashed root pass (26.3/23.3.2/20.3.4, 2026-11-29); then `pip lock` → #2329 (2026-12-07) | pass (2026-10-29); hashed `-c` constraints (root, inside an include, `PIP_CONSTRAINT`, hosted → vendored eject) → fail #2357 (pip ≥ 26.1, 2026-11-30) |
| `${VAR}` in requirement lines + pylock (#1873) | n/a | pass (refuses) | pass: fixed, six refused, not attested (2026-11-26) |
| Out-of-root `-r` include (#1851) | n/a | root-only (documented), eject refused (2026-11-27) | pass: refused, fixed (26.3, 2026-11-27) |
| `pip lock` pylock.toml / `pip install -r pylock.toml` | n/a | pass (26.3, 2026-11-26); sole-package restore refusal is known | pass (26.2.2, 2026-10-29) |
| Patch mirror (`--patch-mirror-url`, new since v5.1.0) | n/a | pass: re-pin, install, vex, rollback, dead/404 mirror skip, takeover (2026-11-26); without the setting → fail #2272 | pass: eject + `--check` with mirror (2026-11-26) |
| Editable `-e ./app`, option lines, marker-split duplicates | n/a | pass (26.2.2, 2026-11-01) | pass (2026-11-01) |
| Extras (`six[foo]`) eject / vendored (#1794) | n/a | pass | pass: refused (2026-11-01) |
| Vendored comment edited then revert | n/a | n/a | fail #977 (needs-human) |
| system-site venv / global `-g` (`--user`) | pass (26.3 system-site, 24.0 `-g`, 2026-11-27) | pass (old) | vendored `pip install --user -r`: pass (24.0/py3.11, py3.12, 2026-11-30; vex warns about a shadowed apt copy, friction) ;  system-site: known non-bug (base copy kept, vex warns out-of-sync), CRLF + marker revert byte-identical (26.3, 2026-11-28) |
| No venv (lock-only) hosted | n/a | `redirect_unconfirmed` / #638 class (closed) | pass |
| UTF-16 / BOM / PEP 263 coding line | n/a | pass BOM / fail-closed UTF-16, latin-1 (2026-11-27) | pass BOM / fail-closed latin-1 (2026-11-27) |
| `pip freeze`-regenerated file, `--max-new-patches` | pass (2026-11-27) | pass (2026-11-27) | pass `--max-new-patches` (2026-11-27) |
| pip 26.3 `--group` from pylock with group markers | n/a | pass (2026-11-27) | pass (2026-11-27) |
| Warm venv: follow the printed reinstall advice | n/a | fail #2302 | fail #2302 |
| `pip lock -r requirements.txt` over a hosted requirements.txt (archive entries, no `version`): re-scan / rollback / list / vex | n/a | fail #2329 (26.3, 25.1; also v5.1.0) | pass: list / `--check` / vex attest via requirements.txt; rollback refuses with residual-reference remedy, which works after `pip lock` re-export (26.3, 2026-11-29) |
| Mirror: fork in another repository of the mirror host (`/other/…` patch-path shape) | n/a | pass: left alone, `redirect_pin_on_unconfigured_host`; list / vex ignore it (2026-11-28) | pass: refused `pypi_requirement_not_pinned` (2026-11-29) |
| Mirror: vendored root + `-r` include → hosted takeover with mirror; follow the printed remedy for the include pin | n/a | pass: root pin moved to mirror, include kept vendored; remedy (revert, move pin, re-scan) works; install / vex / rollback (26.3, 2026-11-29). Totals miscount → #2304 | pass |
| `-g` with hosted / vendored | pass (24.0, 2026-11-27) | refused exit 2 (documented, 2026-11-29) | refused exit 2 (2026-11-29) |
| pip 26.3 `--uploaded-prior-to` with hosted URL pins | n/a | pass (2026-11-28) | n/a |
| Agent, release with several records (#2409: wheel / platform wheel / sdist `artifact_id`) | pass: pure wheel + sdist (urllib3 2.2.2), manylinux own record + macOS record (markupsafe 2.1.5): own applied, other skipped, check / vex / rollback ok (26.3/py3.12, 2026-12-02); copy built from sdist or egg-info → fail #2438 (on c93ae85 the wheel record is skipped, the sdist record still overwrites upstream `__init__.py` and rollback deletes it; 2026-12-12) | n/a | copy installed from the published manylinux wheel: `scan --mode vendored` (with and without `--all-releases`) vendors only its own record, check 0 (2026-12-05); copy built from the sdist → both records vendored onto one line, `vendor --check` 1 for good → fail #2524 (also v5.1.0 / v5.2.0); agent `--all-releases` manifest → `vendor` → check 1 (`patch has no vendored ledger entry` for the sdist sibling) → #2524 variant |
| Agent `.dist-info/RECORD` rewrite (#2417, new in v5.2.0): modify / add / quoted + unicode paths / new subdir / uninstall / rollback / `remove` / `--compile` pyc / leftover other-version dist-info / dotted + mixed-case dist names / repair of a v5.1.0-stale row and the printed `--preserve-state` remedy | pass (26.3/py3.12, 20.3.4/py3.8, uv; 2026-12-03) | n/a | n/a |
| Agent, wheel `artifact_id` spellings (#2688): dashed tags, whole file name (mixed case), `.whl` ending; manylinux + macOS + sdist (markupsafe 2.1.5), pure + sdist (urllib3 2.2.2) | pass (26.3.1/py3.12, 2026-12-12; v5.2.0 fails on the manylinux copy); sdist-built copy → #2438 (partly fixed) | n/a | untested (#2524 spellings) |
| Agent `RECORD` across copies (user site shadowing base site with no venv, `--system-site-packages` venv, two projects sharing one interpreter, interrupted apply / rollback) | pass (uv CPython 3.12.13, pip 26.3, 2026-12-04) | n/a | n/a |
| Hosted / vendored, release with a pure-wheel record + an sdist record (urllib3 2.2.2 shape) | n/a | pins the sdist whatever the order (wheel copy and sdist-built copy); install, `--require-hashes`, vex, rollback pass (26.3/py3.13, 2026-12-06); re-scan noise and artifact choice → #2370 (commented) | pass: wheel record only, check 0, vex (2026-12-06) |
| Hosted / vendored, release with a manylinux-wheel record + an sdist record (markupsafe 2.1.5) | n/a | pass: platform pin skipped, sdist pinned on wheel, sdist-built and egg-info (pip 20.3.4/py3.8) copies; install, vex, rollback (26.3/py3.12, 20.3.4/py3.8, 2026-12-07) | egg-info copy (pip 20.3.4) → both records vendored, check 1 → #2524 (commented 2026-12-07) |
| Hosted `--json` `details.pinChanged` (new since v5.1.0, #2307) | n/a | pass (26.3/py3.12, 2026-12-01): fresh / dry-run true, re-run false, partial rollback → only that package true, edited `#sha256` or old UUID → true, CRLF / name-case rewrite → false, vendored → hosted takeover true, `get` true/false; pylock re-exported upstream beside hosted requirements.txt → null (documented: contested, unattributable) | n/a |
| Agent stale-patch skip (#2515, new since v5.2.0): root pin moved, markers, `-r` include, installed evidence, qualified / mixed-case purl, `scan --prune` | pass (26.3/py3.12, 2026-12-08); second project env (`.tox/py311`) still patched → prune strands it → fail #2572 | n/a | n/a |
| Agent stale skip, no-venv shared interpreter: patched under python3.11 (user site + shadowed apt copy), project moved to 3.13 / six 1.17.0 | pass: stale notice names `rollback <purl> -g`, which restores both copies and drops the record; `scan --prune` keeps the record (2026-12-09) | n/a | n/a |
| socket-patch installed from its own PyPI wheel (#2563, main-built wheel): `--update` refusal / hint for venv, `--user`, `--prefix`, `--root`, `--system-site-packages`, symlinked venv, uv venv, pipx install, pipx run, uv tool, uvx | pass (pip 26.2.2/24.0, py3.13, 2026-12-09); `pip install --target` copy is classed standalone (friction) | n/a | n/a |
| Agent, project declared only in `requirements/*.txt` or `requirements-*.txt` (no root requirements.txt / pyproject / in-project venv), interpreter on PATH (venv on PATH or system) | fail #2641 (scan "No packages found", apply exit 1; also v5.1.0 / v5.2.0; 2026-12-10). With `.venv` or `VIRTUAL_ENV`: pass | n/a | n/a |
| Agent stale evidence from the interpreter on PATH (#2603): transitive dep (python-dateutil → six), `-r` include, pyproject range, undeclared package with a venv on PATH | pass (26.3/py3.12, 2026-12-10); a venv on PATH counts as the project's own env (documented) | n/a | n/a |
| Agent record superseded by a hosted pin (#2593 `patch_superseded`): one-line pin, CRLF + `Six` + hash continuation, marker + continuation; commented-out pin and `-c`-only pin still fail on an edited copy | pass (26.3/py3.12, 2026-12-10); a pin gated off by a false marker still supersedes (backlog 2d) | n/a | n/a |
| Agent record superseded / vendored with no patch files (#2595): superseded record without blobs beside a record with blobs (offline + online), pin in root or a `-r` include; vendored record + agent record in a fresh clone with no `.socket/blobs/` | pass (26.3.1/py3.12, 2026-12-11); warm venv still upstream → `blob_missing` note loops under plain `pip install -r` → #2302 (commented) | n/a | pass: `apply --offline` 0, vex (2026-12-11) |
| Newer patch over one applied from legacy `.socket/blob/` (#2638) | pass: RECORD rehashed, uninstall, rollback (26.3.1/py3.12, 2026-12-11) | n/a | n/a |
| Agent → vendored over a copy holding an older patch (#2463) | n/a | n/a | pass: newer record vendored, check 0 (26.3.1, 2026-12-11); plain reinstall keeps the old copy → #2302 |
| macOS / Windows | blocked (probe workflows off by maintainer decision) | blocked | blocked |

## Backlog

1. #2641, #2572, #2524, #2438, #2357, #2272 (still reproduces on 19f77cf, 2026-12-11), #2302 (same; commented 2026-12-11 with the #2595 `blob_missing` note), #2329: re-verify once fixed (#2357 variants commented 2026-11-30: include `-c`, `PIP_CONSTRAINT`, eject).
2a. `get` of a stale version (needs a batch / view mock). Hosted common path on pip 26.3.1 (needs batch + PyPI JSON mock).
2b. `pinChanged` with the patch mirror (mirror ↔ patch-server takeover) and over a hosted pylock-only project; needs the two-instance mock.
2c. #2524 with the #2688 id spellings (dashed / whole file name), vendored via `mockv.py`. Multi-record follow-ups (hosted pure-wheel + sdist 2026-12-06, manylinux + sdist and egg-info 2026-12-07 done): `rollback` / `remove` of one record after #2524's double entry; agent `--all-releases` manifest on an egg-info copy.
2d. `patch_superseded` over a hosted pin whose marker is false for this interpreter (`six @ <hosted> ; python_version < "3"` beside `six==1.16.0 ; python_version >= "3"`): an edited copy is skipped as superseded and `apply --check` reports in sync. Markers are not evaluated. Contrived shape, not filed (2026-12-10); try a realistic marker-split hosted wiring.
3. Agent RECORD: a real SIGKILL mid-apply (timing harness), Windows `Lib/site-packages` layout once probes return.
4. Maintainer questions still open (details in history): hosted rollback restoring an unpinned root as `==X`; `vendor --revert` vs `rollback` on a one-sided `state.json` merge; residual probe reading only `*.txt` / `*.lock`.
5. Friction (not filed; details in entries 20261209 / 20261128–30): `pip install --target` socket-patch wheel classed standalone; uv-managed Python with no venv lists an aliased site-packages as an extra `(already original)` rollback copy; vendored `--user` vex warns about a shadowed apt copy; the mirror-host warning says "set --patch-mirror-url" when it was set; vendored rollback / re-scan over a `pip lock` pylock prints misleading "changed since vendoring" / "do not contain this package version" lines.

## Known non-bugs

Full list: `known-non-bugs/pip.md` (search with `git grep`). Most likely to be re-filed:
- Hosted restore writes a pip-equivalent line: name case / `_` `.` normalised, hash continuations joined, one hash per PyPI file.
- Hosted over a warm venv stays upstream after a plain `pip install -r` until `--force-reinstall`; `redirect_pypi_stale_install` warns.
- Rollback / eject over a pylock where every package is hosted refuses ("no sibling registry package shows the registry and artifact fields").
- Hosted edits only the root requirements.txt; pins only in a `-r` include → `No requirements.txt entry`.
- Name-less source directories (`./src/six`, `-e ./src/six`) don't contest a pylock wiring.
- `-c` constraints-only pins, ranges and direct URLs are refused by vendored mode (`pypi_requirement_not_pinned`).
- Agent RECORD: `.pyc` rows keep their (empty) hash and the bytecode is deleted; egg-info copies keep `pypi_record_stale` ("no .dist-info/RECORD"): documented.
- `vex` attests a pylock dependency-group package that the venv didn't install: documented verification basis (lock pin / committed artifact).
- Multi-record mocks: return ONE base-purl batch package holding the variant patches, and give the sdist record installed-relative added paths. Per-variant packages double the totals and `src/` paths fail vex; both are harness artifacts (2026-12-06).
- A package kept vendored by a hosted run counted "left to patch": #2304 (cross-ecosystem), not a separate pip bug.
