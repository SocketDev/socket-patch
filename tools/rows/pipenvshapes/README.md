# The other project shapes of Pipenv 2027.0.0, and `install --deploy` (#3152; entry 12-31 21Z)

The 19Z entry ran the new `pyproject.toml` shape (`../pipenvpyproject/`)
and left the rest of the release's diff. These rows run it. All take
`<work> <cli> <port> …` with `../pypi/pyapi.py <port> <log> <six wheel>
six 1.16.0 six.py` running; `PV` is the Pipenv release (`uvx`).

- `rows.sh … <hosted|vendored> <named|pylockonly|group|optional|lib>`:
  a named lock (`[tool.pipenv] pylock_name`), a `Pipfile` with
  `lock_format = "pylock"`, six in `--group dev`, six under `--optional
  extra` of a library, a library with a build backend. The scan, fresh
  clones (`sync`, `sync` with the group or extra, `install --deploy`,
  `verify`), `vex` where six is and is not installed, the undo.
- `remedy.sh … <mode> <format-pylock|use-pylock|none>`: the pylock-only
  refusal's printed remedy followed with the real Pipenv, then the
  refusal's premise (`PREMISE_OLD=1` for releases before 2026.14.2).
- `tamper.sh … <pipfile|pyproject|both|pylockonly>`: the pin's sha256
  zeroed in every lock, then `sync` and `install --deploy` with an empty
  pip cache; the control zeroes a registry hash.
- `deploy.sh … <mode> <direct|ranged|dev|transitive|both>`: `pipenv
  install --deploy`, `sync` and `verify` before the scan, after it and
  after the undo. `transitive` needs a second API serving six 1.17.0.
  `PEPATH=<dir>` puts a `pipenv` first on the scan's `PATH`.
- `wayout.sh … [mode]`: three hand edits of the scanned project (the
  `Pipfile` names the pin and `_meta.hash` follows; the same through
  `pipenv lock`; `version` kept beside `file`).
- `repro.sh <release>`: Pipenv's side alone, no socket-patch.

12-31 21Z on 585a105:

- Named lock, group, optional, library: clean in both modes.
- `lock_format = "pylock"` on a `Pipfile`: the remedy loops (#3015) and
  the premise is false (#2825). Both issues already say that Pipenv
  2026.14.4 checks the archive's hash; `tamper.sh` agrees (2026.14.3
  installs a zeroed hash, 2026.14.4 and later refuse it).
- A hosted pin in the `pyproject.toml` shape is hash-checked.
- `pipenv install --deploy` on 2027.0.0 refuses a lock in which the scan
  pinned a package the `Pipfile` names ("Cannot deploy: six has a
  different locked source"), both modes; transitive packages, a
  `pylock.toml` beside the lock and the `pyproject.toml` shape pass;
  2026.20.3 passes: #3152. Only the `Pipfile` naming the pin too makes
  it pass (`wayout.sh` A).
