# pipenvretain: the upgrade of another package that moves its own dependencies (#3152's comment; entry 01-01 15Z)

Pipenv 2027.0.4 (01-01 14:12Z) rewrote the partial upgrade
(`_resolve_and_update_lockfile`, `pipenv/routines/update.py`). When
`upgrade <other>`, `install <other>==<new>` or `update <other>` changes
the version of one of that package's dependencies, the whole category is
written again from a new resolution. (A second condition, an environment
that is not synced while an old entry is missing from the new resolution,
was read, not run.)
`_get_preferred_pins` keeps an old entry only if it has an exact `version`
(or a VCS `ref` the manifest repeats). A scan's pin has a `file` and no
`version`, so it is resolved again from the `Pipfile`.

`../pipenvafter/rows.sh` does not reach that branch: its other package is
idna, which has no dependency, so nothing "shared" moves. Its eight rows
are the same on 2027.0.3, 2027.0.4 and 2027.0.5.

All need `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py`
running, except `repro.sh`. No `rm -rf`: each run makes directories of its
own.

- `MODE=hosted|vendored PV=<release> [SHAPE=direct|transitive] rows.sh
  <work> <cli> <port>`: a `Pipfile` with six 1.16.0 and requests 2.25.1
  (urllib3 1.26.x, idna 2.x, chardet), locked, synced, scanned. Then
  `upgrade requests==2.31.0`, `install requests==2.31.0`, `update
  requests` (the `Pipfile` edited first) and the control `upgrade
  certifi`; after each, six's lock entry, a new venv, `apply --check`,
  `vex`, Pipenv's "Also updating" line. `transitive`: six comes with
  python-dateutil and its lock entry is put at 1.16.0 by hand.
- `PV=<release> named.sh <a scanned base of rows.sh> <new work dir>`:
  #3152's first option (the `Pipfile` names the pin, `_meta.hash`
  follows), then the same two commands.
- `PV=<release> pyproject.sh <new work dir> <cli> <port> <mode>`: the same
  question in a `pyproject.toml` and `pylock.toml` project.
- `repro.sh <release>`: Pipenv alone; six's entry gets the hosted shape by
  hand, pointing at PyPI's wheel.

On 585a105 (01-01 15Z):

- 2026.20.3 (`repro.sh`) and 2027.0.3 keep the pin in every row.
- 2027.0.4 and 2027.0.5 drop it in the three requests rows, hosted and
  vendored (vendored: 2027.0.5), direct and transitive, `Pipfile` and
  `pyproject.toml`: the registry entry is back, a new venv imports
  upstream, and Pipenv says "Also updating idna, six, urllib3 to keep
  dependencies compatible." The venv the command itself synced keeps the
  patched copy. The control keeps the pin.
- Vendored: `vendor --check` exits 1 ("wiring missing"), `vex` withholds
  (`vendor_unwired`), a second scan wires it again. Hosted: `list` and
  `vex` (exit 2) find nothing.
- With the `Pipfile` naming the pin, 2027.0.5 keeps it (hosted loses
  `index`, the vendored `file` comes back as `path`).

A lesson for the next release: a diff that rewrites a command needs a row
whose fixture takes the new branch. Read the condition, then build the
project that makes it true; the standing rows only say the old branch is
unchanged.
