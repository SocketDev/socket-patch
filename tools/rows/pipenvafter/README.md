# pipenvafter: Pipenv's own commands after a pin, per release

`MODE=hosted|vendored PV=<release> rows.sh <work> <cli> <port>`, with
`../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running. A
Pipfile with `six==1.16.0` (patched) and `idna==3.6`, locked by Pipenv
`$PV`, scanned. Then eight commands, each on a copy of the scanned project
with a venv of its own: bare `upgrade`, `upgrade idna==3.7`, `update
idna`, `install idna==3.7`, `install certifi`, `uninstall idna`, bare
`install`, `update --lock-only`. After each: the shape of six's lock
entry, what a new venv synced from the lock imports, `apply --check`,
`vex`.

Read the release's diff first: `pip download --no-deps pipenv==<v>`,
unzip, `diff -ru --exclude=patched --exclude=vendor`.

On 585a105 (12-30 15Z), Pipenv 2026.20.1 beside 2026.20.3 (published
10:35Z that day; 2026.20.2 at 09:38Z), both modes: the same line for line.
The six commands on another package keep the pin and a new venv imports
the patched six. Bare `pipenv upgrade` and `update --lock-only` lock six
again from the Pipfile, in both releases: the registry entry is back, a
new venv imports upstream, `vex` has nothing to attest (exit 2 hosted,
exit 1 with `vendor_unwired` vendored), and a second vendored scan wires
it again. `docs/testing/pipenv-compatibility.md` has the class
("Relocking drops the reference … a silent unpatch. Re-run Socket Patch
afterwards").

The 20.3 diff changes how `upgrade` with no package decides an entry is
modified (`_has_new_source`: a lock entry with a `file` or `path` and no
`index` under a Pipfile entry with neither). A pin has no `version` key,
so both releases already call it modified. `../toolrelease/pipenv_row.sh`
gives the same output under both releases too.

01-01 01Z on 585a105, Pipenv 2027.0.1 (published 00:40Z) beside 2027.0.0,
both modes: the same line for line. So are `../pipenvshapes/deploy.sh …
direct` (#3152), `../pipenvaudit/green.sh` (#3154),
`../pipenvpyproject/rows.sh … new|mig` and `migrate.sh` (#3151, #2329).
The release's diff (856 lines outside `patched/` and `vendor/`) touches
the import of a requirements file with constraints
(`../pipenvimport/`), the pin check of `pipenv migrate` (a `path` is
compared with a leading `./`; the scan writes `file`), and the resolver
(wheels of another platform are dropped when locking).

01-01 07Z on 585a105, Pipenv 2027.0.2 (published 06:22Z) beside 2027.0.1,
both modes: the same line for line, and so are `deploy.sh … direct` and
`… both`, `green.sh`, `../pipenvpyproject/rows.sh … new`, `migrate.sh`
and the eleven layouts of `../pipenvimport/rows.sh`. The release's diff
(575 lines of `diff -ru` outside `patched/` and `vendor/`) checks every
sha256, sha384 and sha512 checksum of a URL fragment (the scan writes
`#sha256=` alone), resolves a package named to `upgrade` or `update`
from its `Pipfile` entry, wraps a requirements import in a restore, and
writes through a symlinked lock. Under `--json` the scan refuses such a
lock and writes nothing; the plain vendored run and the refusal's JSON
code are the comment of that hour on #3057 and #3157 (`../sharedpair/`).

`PV=<release> named.sh <a scanned base of rows.sh>`: `pipenv upgrade
six`, `update six`, `upgrade six==1.16.0` and `lock`, which name the
pinned package or lock everything. Each locks six again from the
`Pipfile` on both releases: the registry entry is back and a new venv
imports upstream, the class `docs/testing/pipenv-compatibility.md`
names ("Relocking drops the reference").
