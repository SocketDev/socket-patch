# Pipenv's lock audit, SBOM and artifact check over a pin (#3154; entry 12-31 23Z)

The 21Z entry read `pipenv audit`, `pipenv sbom` and `pipenv attest` in
Pipenv 2027.0.0 and left them. These rows run them. `PV` is the Pipenv
release (`uvx`); the stand-ins are `../pypi/pyapi.py <port> <log> <idna 3.6
wheel> idna 3.6 idna/core.py` (four live advisories) and the same for
`six` 1.16.0 `six.py` (none).

- `rows.sh <new work> <cli> <port> <hosted|vendored|control> [policy]`:
  `audit --locked` (also `--require-hashes`, `--lockfile Pipfile.lock`),
  `audit`, `sbom` (plain, `--strict`, `--require-hashes`), `verify
  --artifacts <wheelhouse>` and `verify`, after a fresh `sync`, before and
  after the pin. `control` is no scan: the user's own `file` URL of the
  untouched wheel, locked by Pipenv. `policy` adds `[pipenv.supply-chain]
  allow-source`. `PREAUDIT=1` installs pip-audit into the virtualenv:
  releases before 2026.19 do not install it by themselves and say
  "Vulnerability audit aborted", exit 1 (the first rows on 2026.8.0 and
  2026.0.3 said nothing for that reason).
- `green.sh <new work> <cli> <port> <mode>`: `six` alone, so the gate is
  exit 0 before the scan; the gate after the scan and after the undo.
- `keepversion.sh <a work dir of rows.sh> <cli> <port> <mode>`: a hand
  edit, `"version": "==3.6"` beside the pin; a fresh `sync`, the audit,
  the SBOM, `install --deploy`, then `vex`, `vendor --check`, a second
  scan, the undo.
- `oldkeep.sh <new work> <cli> <port> <mode> <release>`: the same edit on
  an older Pipenv in its own uv venv (Python 3.8.20 up to 2022; pip 24.0
  and the setuptools pins of `scripts/backtest-pipenv.py`). 2020 to 2022
  ignore `PIPENV_PYTHON`: the script makes the project's virtualenv with
  `pipenv --python` first. 2020.11.15 still fails to lock here.
- `repro.sh <release>`: Pipenv's side alone, no socket-patch.
- `uvsbom.sh <new work> <cli> <port> <mode>`: `uv export --format
  cyclonedx1.5` before and after a pin.

12-31 23Z on 585a105:

- From Pipenv 2026.15.0 on, `audit --locked` refuses an entry with no
  exact `version` ("Cannot audit six without an exact locked version"):
  exit 1 on 2026.15.0 to 2026.18.0, exit 2 on 2026.20.3 and 2027.0.0,
  hosted and vendored. 2026.8.0 to 2026.14.5 still name the release. A
  green gate goes red after the scan and green after the undo. 2026.0.3's
  `--locked` finds no lock before or after.
- `pipenv sbom` (2026.19.0 on) gives the pinned package no version
  (`pkg:pypi/idna`).
- The control gets both: the rule is Pipenv's.
- With `version` kept: the audit and the SBOM are right, `sync` installs
  the patch on nine releases (2018.11.26 to 2027.0.0), `requirements` is
  equal, `pipenv install <other>` keeps the entry, `vex` and the undos are
  right; a second hosted scan drops `version` again and a second vendored
  scan refuses (`pypi_pipenv_source_already_exists`).
- A `pyproject.toml` and `pylock.toml` project: the pin has a `version`,
  the SBOM is right, and the audit still refuses (Pipenv maps a pylock
  `archive` to a version-less entry).
- `allow-source`: after a hosted scan `sbom` and `verify --artifacts`
  exit 1 ("is not in the configured allow-source list"); vendored passes.
- `verify --artifacts` over a wheelhouse of registry wheels says the
  pinned one is missing; that is the check working.
- `pipenv attest <wheel>` in a `Pipfile` project asks for `--publisher`
  before it reads anything; `rows.sh` does not run it.
- uv 0.11.32: the component keeps `version`; hosted gets a purl with a
  `download_url`, vendored no purl (a path source). No control was run.
