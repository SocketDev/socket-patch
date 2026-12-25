# The undo of a `pylock.toml` pin over the environment that installed it (#3087; entry 12-25 01Z)

`rollback` says unwired packages keep their patched bytes "until the next
package-manager install". These rows run that install against the real
tools, over the environment that holds the patched build. `ROWS_HOME`
holds `sp-main` (the built binary); the patch service is
`../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six 1.16.0 six.py`
(`pip download six==1.16.0 --no-deps` fetches the wheel).

- `pylock_warm.sh <label> <hosted|vendored> [rollback|revert|remove]`: a
  project whose `pylock.toml` is `uv export --format pylock.toml` of
  `six==1.16.0` and `idna==3.7`. An install, the scan, `uv pip sync` and
  `uv pip install -r` over the environment, a new environment on the
  pinned lock, the undo, the two installs again, then `uv pip sync
  --reinstall-package six`. `UVBIN` picks the uv (`uv pip install --target
  <dir> uv` gives another release at `<dir>/bin/uv`).
- `pyctl_warm.sh <label> <uvlock|requirements|script|pylock-pip>
  <hosted|vendored> [rollback|revert|remove]`: the controls (a `uv.lock`
  project under `uv sync`, a requirements file under pip 24.0), a PEP 723
  script lock under `uv run --script`, and the pylock under pip (`PIPV`,
  default 26.2.2). `FRESH=1` installs into a new environment after the
  scan: pip keeps an installed upstream build through the scan's pin, so
  without it the pip rows never hold the patch and the undo rows say
  nothing.

12-25 on 585a105. After every undo of a `pylock.toml` pin (hosted
`rollback` and `remove`; vendored `rollback`, `remove` and `vendor
--revert`) uv 0.11.32 and 0.14.0 report "Checked 2 packages" and pip
26.2.2 reports "Requirement already satisfied"; the patched six stays, and
no `pypi_reinstall_required` warning is raised. `uv pip sync
--reinstall-package six pylock.toml`, and `pip uninstall -y six` followed
by `pip install -r pylock.toml`, restore the upstream build. The controls
get the advisory. A script lock is clean: uv rebuilds its environment. On
both uv releases a plain `uv sync` after the undo of a `uv.lock` pin
replaces the patched build, although the advisory says it does not.
The red test: `entries/refactor/20261225T011725Z.patch`.

## 12-25 05Z: the lock's other names and writers (#3087's comment)

- `pylock_warm.sh` takes `LOCK=pylock.dev.toml` (a named lock) and
  `COMPILE=1` (the lock from `uv pip compile --python-version 3.12
  --format pylock.toml`). Both give the rows above.
- `twolocks.sh <label> <hosted|vendored> [rollback|revert|remove]`: one
  project with `pylock.toml` and `pylock.dev.toml` (the second with a
  dependency group), both locking six. A new environment from each lock
  before the scan, after it and after the undo, `list`, `vex`, a second
  scan. Clean: both locks pinned, both back byte for byte.
- `pdm_warm.sh <label> <hosted|vendored> [rollback|revert|remove]`: a PDM
  project with `pdm config -l lock.format pylock`, so `pdm lock` writes
  `pylock.toml` (`created-by = "pdm"`) and `pdm install` reads it. `PDM`
  is the binary (`UV_TOOL_DIR=<dir> UV_TOOL_BIN_DIR=<dir>/bin uv tool
  install pdm==2.29.7`). `FORMAT=pdm` locks the same project as
  `pdm.lock` (the control); `UVREMEDY=1` runs `uv pip sync
  --reinstall-package six` before `pdm sync --reinstall`.

PDM's HTTP client sends a plain-http loopback request through the
sandbox's proxy, which answers 405, so `pdm install` of a hosted pin
fails here with "Some package operations failed" (`pdm install -v` names
the 405). The script runs the installs that take the wheel from the
stand-in without the proxy variables, after a proxied attempt has fetched
what PyPI serves. That is the sandbox's matter, not the product's.

On 585a105 with PDM 2.29.7: PDM installs the hosted and the vendored pin
of its pylock. After every undo `pdm install` and `pdm sync` report
"nothing to do" and keep the patched six; no `pypi_reinstall_required`
warning is raised, where the `pdm.lock` control gets it with `pdm sync
--reinstall`. That command restores the upstream build, and so does uv's.
The hosted undo returns the lock equal as TOML and respaced in the two
restored values; `pdm lock` writes the original bytes back. `lock.format`
exists from PDM 2.25.0, which does not start here (a dependency of its
own).
