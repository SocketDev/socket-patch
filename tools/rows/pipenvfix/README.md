# `pipenv audit --fix` over a pin (entry 01-01 01Z; #3154)

The 12-31 23Z entry read `pipenv audit --locked --fix` (it re-locks a
candidate and writes it when the candidate audits clean) and left it.

`[PV=2027.0.1] fix.sh <new work> <cli> <port> <hosted|vendored|none>`,
with `../pypi/pyapi.py <port> <log> <idna 3.6 wheel> idna 3.6
idna/core.py` running. A `Pipfile` with idna 3.6 (four live advisories
the stand-in's patch does not claim) and six. Four commands, each in a
fresh clone after `pipenv sync`: `audit --locked --fix`, the same with
`--dry-run`, `audit --fix`, the same with `--dry-run`. After each: the
exit, `git status`, idna's lock entry, what is installed, `vex`.

01-01 01Z on 585a105, Pipenv 2027.0.1:

- `audit --locked --fix` (and `--dry-run`) after a pin, both modes:
  exit 2, "Cannot audit idna without an exact locked version", before any
  re-lock. Nothing is written and the patched idna stays installed. That
  is #3154's refusal; the fix path is never reached. The control re-locks
  and exits 1 ("Candidate audit failed. Lock unchanged": the `Pipfile`
  pins 3.6).
- `audit --fix` is pip-audit's own fix in the virtualenv: it installs
  idna 3.15 over the patched 3.6 and writes no project file, with a pin
  and in the control alike. The lock still pins the patch, the next
  `pipenv sync` puts it back, and `vex` attests the lock's 3.6.
