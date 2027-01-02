# pipenvfollow: a pin in a section the upgrade does not name (#3152's second comment; entry 01-02 09Z)

Pipenv 2027.0.7 (01-02 08:31Z) lets other lock sections follow
`default`: when `upgrade <pkg>`, `install <pkg>==<new>` or `update <pkg>`
moves a dependency that another section holds at the old version, that
section is resolved again and written from the new resolution
(`following`, `_get_outdated_shared_pins`, `_follow_default_pins` in
`pipenv/routines/update.py`). A scan's pin has no `version`, so it goes,
as in `../pipenvretain/`.

`../pipenvretain/rows.sh` does not reach the branch: its pin is in the
section the command names. Needs `../pypi/pyapi.py <port> <log> <six
wheel> six 1.16.0 six.py` running. No `rm -rf`.

- `MODE=hosted|vendored PV=<release> rows.sh <work> <cli> <port>`:
  `[packages]` requests 2.25.1, `[dev-packages]` six 1.16.0 (patched) and
  idna; locked, synced with `--dev`, scanned. Then `upgrade
  requests==2.31.0`, `install requests==2.31.0`, `update requests` (the
  `Pipfile` edited first) and the control `upgrade certifi`; after each,
  develop's six entry, idna in both sections, a new venv (`sync --dev`),
  `apply --check`, `vex`, Pipenv's own lines.
- `PV=<release> named.sh <a scanned base of rows.sh> <new work dir>`:
  #3152's first option under `[dev-packages]`, then the first two
  commands.

On 585a105 (01-02 09Z), both modes:

- 2027.0.6 keeps the pin in the three requests rows and leaves
  develop's idna at 2.10; the new venv's sync then fails ("Conflicting
  pins for idna: [packages] requires ==3.22, [dev-packages] requires
  ==2.10").
- 2027.0.7 drops it in the three rows: develop's six is the registry
  entry, develop's idna 3.22, a new venv imports upstream. Pipenv says
  "Upgrading idna in [develop] dependencies." and "Also updating idna,
  six to keep dependencies compatible." `vex` exits 2 hosted ("No
  patches in this project") and 1 vendored (`vendor_unwired`).
- The control keeps the pin on both.
- With the `Pipfile` naming the pin, 2027.0.7 keeps it (hosted loses
  `index`, the vendored `file` comes back as `path`).

The same day, 2027.0.7 beside 2027.0.6, both modes, the same line for
line: `../toolrelease/pipenv_row.sh`, `../pipenvafter/rows.sh`,
`../pipenvretain/rows.sh` (direct).

Not run: a transitive pin in the following section; a category other
than `[dev-packages]`; the `pyproject.toml` and `pylock.toml` shape
(`_update_shared_pins_in_extras`); Pipenv alone.
