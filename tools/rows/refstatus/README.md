# Two variants of `../hapi.py` (entry 12-27 09Z)

- `status.patch`: `HAPI_STATUS=<status>` answers every reference with that
  status (`build_failed`, `pending_build`, `forbidden`, `not_found`, an
  unknown word). Count `POST …/patches/package` in the log for the reuse
  of an answer (#1912). On 585a105: one request per run, two for
  `pending_build` in vendored mode; hosted mode exits 0 with a reason per
  package, vendored mode exits 1.
- `advisories.patch`: every patch carries three advisories, two of which
  share a CVE, with the severities `moderate`, `Critical` and `weird`
  (#1880). On 585a105 the `--verbose` preview of `scan` and the listing of
  `get` print the shared CVE twice and the severities as sent; the rows of
  `scan` and `show` print it once, upper case.

Apply with `patch -o hapi_s.py ../hapi.py status.patch`.

The failure list of #1838: `../stage.py` for seven packages, the seven
`afterHash` blobs removed, `../ctltext/errsrv.py <port> 500 json` as the
API, then `apply` twice and `repair`.
