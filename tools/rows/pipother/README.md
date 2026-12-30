# A hashed requirements pin from an index with its own build, and the undo

- `mkcorp.py <pypi wheel> <out dir>`: writes a PEP 503 index under
  `<out dir>/simple` with the index's own build of the wheel (one line
  appended to its first `.py` member, `RECORD` rewritten) and prints its
  sha256. `MKCORP_SAME=1`: the wheel as PyPI serves it (a faithful mirror).
  Serve it with `python3 -m http.server <port> --bind 127.0.0.1` from
  `<out dir>`.
- `rows.sh <cli> <work> <api-port> <index-port> [row ...]`, with
  `CORP_SHA=<the printed sha256>`: four projects by where the index is
  declared: `pypi` (nowhere), `file` (an `--index-url` line in
  `requirements.txt`), `conf` (`pip.conf` through `PIP_CONFIG_FILE`), `env`
  (`PIP_INDEX_URL`). Per row: `pip install --require-hashes` into a new
  target before the scan, after the hosted scan and after the undo (which
  build it installs, or pip's error), the envelopes' codes, and the file
  after the undo. `UNDO="remove pkg:pypi/six@1.16.0 --yes"` replaces the
  undo. Needs `../pypi/pyapi.py <api-port> <log> <six wheel> six 1.16.0
  six.py`; the undo asks the real PyPI for the hashes.
- `summ.py`: an envelope's status, counts, codes and warning texts.

Entry 12-30 03Z, pip 24.0, 585a105: in the three rows with another index
the scan replaces the index's build with the patched public build, the
undo exits 0 with PyPI's two hashes, and pip then stops with "THESE
PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE". With
`MKCORP_SAME=1` the install passes after the undo. In the comment on
#2475.

A file whose only requirement is the pin comes back on one line: the
continuation layout is read off the file's other hashed lines.
