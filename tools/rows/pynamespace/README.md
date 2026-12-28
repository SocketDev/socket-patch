# Python namespace packages in agent mode (entry 12-28 15Z)

`rows.sh <work> <cli> <pip|uv> [native|legacy]`: two distributions that
share one top-level directory, installed into a project venv by the real
tool. `native` is `jaraco.functools` 4.1.0 beside `jaraco.classes` 3.4.0
(PEP 420, no `__init__.py` in `jaraco/`); `legacy` is `zope.event` 4.6
beside `zope.deprecation` 4.4.0 (a `*-nspkg.pth` each). An agent record for
one file of the first is staged by `../stage.py`; then `apply --offline`,
what Python imports from each, `apply --check`, `vex`, `list`, the sibling
uninstalled and installed again, `rollback`, and the site-packages tree
against the install. `PURLNAME=<name>` keys the record by another spelling
(`jaraco.functools` for `jaraco-functools`).

On 585a105, pip (Python 3.12.3) and uv 0.11.32, both kinds, both
spellings: clean. The one file is patched and imported, the sibling is
untouched and survives its own reinstall, the check passes, `vex` attests,
and the undo leaves the tree identical to the install.
