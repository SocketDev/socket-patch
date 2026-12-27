# recordearlier: the remedy for a `RECORD` row an earlier run left stale

`apply` over a file an earlier run patched cannot check the file's
`RECORD` row without the before-blob (`pypi_record_stale`) and names
`socket-patch rollback --preserve-state` followed by `socket-patch
apply`.

- `rows.sh <cli> <work dir> [port]`: real pip and `six` 1.17.0, a record
  from `../stage.py`, the before-blob from `../cargovendor/cargoapi.py`.

12-27 19Z, `main` 585a105: clean. Offline the rollback exits 1 and says
to run without `--offline`. Online it downloads the blob, restores the
file and keeps the record; the `apply` after it rewrites the row to the
patched file's hash and size, and `pip check` passes.
