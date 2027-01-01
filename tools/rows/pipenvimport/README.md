# A pinned `requirements.txt` imported into Pipenv (entry 01-01 01Z)

Pipenv 2027.0.1 (01-01 00:40Z) applies a `-c` file's limits when
`pipenv install -r requirements.txt` imports a requirements file, and
refuses a contradiction (`RequirementsConflictError`, exit 2). The scan
turns a requirements pin into a URL or a path, which "has no place for a
version limit", so these rows import a scanned project.

`[PVS="2027.0.0 2027.0.1"] rows.sh <new work> <cli> <port>
<hosted|vendored|none> <plain|c_exact|c_hash|c_range|c_bare>`, with
`../pypi/pyapi.py <port> <log> <idna 3.6 wheel> idna 3.6 idna/core.py`
running. `none` is the control (no scan). After each import: the exit,
the `Pipfile` entry, the lock entry, what the virtualenv holds, `vex`.

01-01 01Z on 585a105, both releases, line for line the same:

- Hosted, all five layouts, and vendored `plain`, `c_exact`, `c_hash`,
  `c_range`: exit 0, the `Pipfile` and the lock name the pin, the patched
  idna is installed, `vex` attests. The wheel's file name carries 3.6, so
  2027.0.1 finds the limit met and prints nothing.
- Vendored `c_bare` (a bare `idna`, the pin in the constraints file): the
  scan refuses before the import (`idna is not pinned to ==3.6`, exit 1,
  nothing written), as the 12-19 01Z entry's ten pip layouts had it.

Not run: a constraint the pinned release breaks (the scan would not pin
it), a remote requirements file, Pipenv before 2027.
