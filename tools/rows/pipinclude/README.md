# A pip pin in a file `requirements.txt` includes, by the include's name (L1674; entry 12-31 15Z)

The 10:00Z entry left "requirement file names by case": two readers lower a
name before they test `.txt` / `.in` (the Python crawler's declared scope,
`constraint_readers_in`) and two do not (`is_export_name` in core
`vendor/pypi.rs`, `format_of` in `patch/redirect/upstream/mod.rs`, which
calls anything else `Unsupported`). pip takes any name after `-r`.

    [MODE=hosted] [PORT=<port>] rows.sh <work dir> <cli> <tools/rows dir> - requirements/base.txt requirements/base.pip deps base.TXT base.in

Per name: a project whose `requirements.txt` is `-r <name>` with
`six==1.16.0` in `<name>` (`-`: in `requirements.txt` itself), against
`../pypi/pyapi.py`. The scan and what it wrote; the commit installed by
`uv pip install -r requirements.txt` in a fresh clone; `vendor --check`;
`vex`; then `vendor --revert`, `rollback` and `remove <purl>`, each against
the tree before the scan.

On 585a105 (Linux, a debug build, uv 0.11.32):

- vendored, all six names: the scan exits 0 and rewrites the named file; the
  fresh clone installs the patched `six`; `vendor --check` exits 0; `vex`
  one `not_affected` statement; each undo exits 0 and leaves the tree byte
  for byte.
- hosted, the pin in `requirements.txt`: pinned, installed patched, attested,
  both undos byte for byte. In an include (`requirements/base.pip`, and
  `requirements/base.txt` in the bench's pip project): `skipped`,
  `redirect_requirements_entry_not_found`, nothing written. That is row P4 of
  `docs/design/lock-model-divergences.md`, decided. So `format_of` never
  meets an include: hosted mode pins the root file only.

The bench's pip project cannot run the undo (its stand-in has no upstream
registry: `hosted_restore_refused` in the control too); `pyapi.py` over a
real wheel can, with PyPI reachable.
