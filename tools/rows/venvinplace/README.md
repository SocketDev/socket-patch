# A venv made again in place after its base Python was upgraded

`python3 -m venv .venv` over an existing venv, without `--clear`, keeps the
old `lib/python3.13/site-packages` beside the new
`lib/python3.14/site-packages`. The crawler lists every `lib/python3.*`
directory of a venv, so it reads both.

- `rows.sh <cli> <work-dir> [both|stale-only|reinstall]`: the release in
  both site dirs, only in the old one, or in both with the live copy
  reinstalled by pip after `apply`. Per row: `apply --offline`, each copy's
  state, what `bin/python` imports, `apply --check`, `vex`. The row removes
  the venv's interpreter links before the second `venv` call: `venv` keeps
  links that exist, so without that `bin/python` stays the older build and
  nothing is stale.

On 585a105 (12-22 15Z): `both` patches both copies and the interpreter
imports the patched one; `reinstall` fails `apply --check` (exit 1) and
`vex` writes no document, since every copy is checked; `stale-only`
patches the old copy and attests while `bin/python` cannot import the
package at all.
