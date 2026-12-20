# Control characters in text the CLI did not write

Three sources, each run through every command that prints it; count the
escape bytes with `grep -c $'\x1b'` and read them with `cat -v`.

- `mkhapi.py ../hapi.py > hapi_ctl.py`: the patch-service stand-in with
  `HAPI_TEXT` appended to every free-text field of a record. `show` is the
  control (stripped); `get <purl> --dry-run`, `scan` in each mode and
  `scan --dry-run --verbose` are the rows.
- `errsrv.py <port> <status> <json|text>`: a host that answers every
  request with one status and a hostile body. Point `--api-url`,
  `--patch-server-url` and `--proxy-url` at it and run `scan`, `get` and
  `show`.
- `manifest.py`: a manifest with the bytes after one package key and one
  file path. Run `list`, `apply --offline`, `apply --check --offline`,
  `rollback --offline --dry-run`, `remove <purl> --offline --dry-run`,
  `repair --offline` and `vex --offline` over it, restoring the manifest
  between runs.

Entry 12-20 15Z (#3011): `scan` rows and preview, the listing of `get`,
the final `Error:` line for a 500 or a non-JSON body, and `apply`,
`rollback`, `remove` and `vex` over the manifest print the bytes; `show`,
`list`, `repair` and every `--json` form do not. A 403 body is not
quoted. Names and versions of installed packages and the keys of a
`package-lock.json` are not printed by these commands.

The red tests are in `entries/refactor/20261220T151122Z.patch`.
