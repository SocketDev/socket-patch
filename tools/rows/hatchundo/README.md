# The undo over a Hatch, Poetry or Composer install that holds the patch (#3087's comment; entry 12-25 03Z)

`rollback` says unwired packages keep their patched bytes "until the next
package-manager install". These rows run that install against the real
tools, over the environment that holds the patched build. `ROWS_HOME`
holds `sp-main` (the built binary). For the two Python scripts the patch
service is `../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six 1.16.0
six.py` (`pip download six==1.16.0 --no-deps` fetches the wheel).

- `hatch_warm.sh <label> <hosted|vendored> [rollback|revert|remove|plain]`:
  a hatchling project on `six==1.16.0` and `idna==3.7`. `hatch env create`,
  the scan, `hatch run` twice, the scan's remedy (`hatch env remove
  default`) so the environment holds the patch, the undo, `hatch run`
  twice, `hatch env remove default` again. `HATCHBIN` is a directory that
  holds `hatch` (`uv venv <dir> --python 3.12`, then `uv pip install
  --python <dir>/bin/python hatch==<v>`); `INSTALLER=pip|uv` sets the
  environment's installer; `DECL=env` declares the two packages in
  `[tool.hatch.envs.default]`; `plain` prints rollback's human output;
  `DUW=400` prints the whole `direct_url.json`. Hatch's data and cache
  directories are under the row.
- `poetry_warm.sh <label> <hosted|vendored> [rollback|revert|remove]`: the
  same for Poetry with an in-project venv. `POETRY` picks the release
  (`--prerelease=allow` and Python 3.11 install a 1.x), `NOPKGMODE=1`
  drops `package-mode` for 1.x before it, `FRESH=1` installs into a new
  environment after the scan (Poetry before 1.4 keeps the upstream build
  through the pin, so without it the undo row says nothing).
- `composer_warm.sh <work-dir> <cli> [rollback|remove]`: a real Packagist
  package (`PKG`, `VER`, `FILE`; psr/log 3.0.0 by default), `composer
  install`, the hosted scan against `../relochint/capi_zip.py` serving the
  installed package with a marker in `FILE`, `composer install`, the undo,
  `composer install` twice, with the lock entry's and `installed.json`'s
  references after each. The project sets `secure-http: false`, since the
  stand-in is plain http.

12-25 on 585a105. After every undo of a Hatch pin (hosted `rollback` and
`remove`; vendored `rollback`, `remove` and `vendor --revert`) `hatch run`
keeps the patched six, twice, on Hatch 1.18.2 (pip and uv installers) and
1.9.7; `hatch env remove default` restores the upstream build. A vendored
scan refuses the uv installer. Poetry 2.4.3 (both modes) and 1.8.5 replace
the build on the next `poetry install`; Poetry 1.3.2 prints the update and
keeps it. Composer 2.8.12 upgrades the package back (the undo restores the
entry's `source`, whose reference Composer compares). The red test for
Hatch: `entries/refactor/20261225T031023Z.patch`.
