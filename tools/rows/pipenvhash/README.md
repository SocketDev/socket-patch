# Vendored Pipenv and the wheel's hash on a current Pipenv (L1675, L1676; entry 12-31 15Z)

`pypi_pipenv_hash_export_unsupported` says "`pipenv requirements --hash`
(Pipenv 2023.7.9 and later) exports the vendored wheel without a hash …
`pip install -r` … refuses the whole install; export without `--hash`, or
use `--mode hosted`". **#3053 (the Pipenv hunt, 12-22) already says this is
false from Pipenv 2026.14.4 on.** List a tool's `pm:<tool>` issues before a
row on one of its warnings.

    row.sh <work dir> <cli> <tools/rows dir> <port> <pipenv version> [vendored|hosted]     (PYV, default 3.12)
    [MARKER=<text>] samebytes.sh <work dir> <cli> <tools/rows dir> <port> <pipenv version>

`row.sh`: a `Pipfile` (six, idna) locked and synced by that Pipenv through
`uvx`, the scan against `../pypi/pyapi.py`, the warning if printed, what
`pipenv requirements --hash` exports for both packages, and pip installing
that export into a new venv.

`samebytes.sh`, after `row.sh … vendored`: the stand-in again, serving the
same bytes (the control) or, with `MARKER`, other bytes under the same
patch uuid. On fresh clones of the scanned commit: a second scan; the
committed wheel deleted and then a scan, `repair`, `vendor`. After each,
whether the wheel's sha256 is the one `Pipfile.lock` records,
`vendor --check`, and `pipenv install --deploy` into a new venv.

On 585a105, Pipenv 2026.20.3 (Linux, Python 3.12, pip 26.3 in the new venv):

- The scan exits 0, wires `{"file": "./.socket/vendor/pypi/<uuid>/six-1.16.0-py2.py3-none-any.whl", "hashes": [<the wheel's>]}`
  and prints the warning. `pipenv requirements --hash` writes the wheel's
  line with `--hash=sha256:<the wheel's>`, and pip installs the export
  (exit 0, the patched `six`). #3053's table ends at 2026.14.4; this is the
  same on 2026.20.3.
- Other bytes for the same uuid: a second scan is `already_vendored` and
  changes nothing. With the wheel lost, the scan (`vendor_redownload_failed`)
  and `repair` (`vendor_artifact_redownload_failed`) exit 1 with "the
  downloaded artifact does not match the recorded SHA-256; the existing
  artifact, lockfiles and ledger were preserved". The lock's hash never
  names bytes the directory does not hold.
- The same bytes again: the scan and `repair` put the wheel back
  (`rebuilt: 1`), the hash matches, `vendor --check` and
  `pipenv install --deploy` exit 0.
- A bare `vendor` in that project is `noManifest`, exit 0, and says "1
  vendored entry is tracked in the ledger — `socket-patch repair` verifies
  it"; the wheel stays lost until `repair` or a scan.
