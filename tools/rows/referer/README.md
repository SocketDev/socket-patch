# What a followed redirect tells the next host (entry 12-27 03Z; L1411)

Every HTTP client of the CLI follows redirects, and reqwest's default
sends the URL that redirected as `Referer` to the host the redirect leads
to: the whole URL but its userinfo. A patch URL holds the grant token in
its path; a private registry can take its token as a path level or a
query value.

- `front.py <front-port> <store-port> <upstream> <log> [prefix ...]`: a
  patch service (or a registry) that hands its downloads to another origin.
  The front forwards to a stand-in (`../pypi/pyapi.py`, `../hapi.py`, a
  public registry with `FRONT_PROXY=1`) and answers a GET under a prefix
  (default `/patch/`) with a 302 to the store; the store serves the bytes
  and logs every header. The store URL holds nothing of the front's, so
  what the store's log shows of it came in a header. `FRONT_STRIP` (a
  token as a leading path level), `FRONT_LOCATION` (a Location of your own,
  e.g. a signed URL on a closed port), `FRONT_TAMPER=1` (no redirect: the
  download plus one byte), `FRONT_TLS=<dir>` (https, with the repository's
  `crates/socket-patch-core/tests/tls-ca`), `FRONT_STATUS`, `FRONT_HOST`.
- `storelog.py <log>`: the store's requests and how many carry a Referer.
- `rows.sh <cli> <work>`: a vendored and a hosted pip scan, a pip undo
  whose registry lookup goes to a registry with its token in the path, a
  hosted uv scan (lock only: one download; after `uv sync`, a second one
  for the stale-install probe). Its head says which stand-ins it wants.

On 585a105 the store is sent
`referer: http://127.0.0.1:18602/patch/pypi/six/1.16.0/<grant token>/<uuid>/six-1.16.0-py2.py3-none-any.whl`
by the vendored scan, the hosted pip scan and (twice) the hosted uv scan,
`referer: http://127.0.0.1:18612/tok-SECRETREGISTRYTOKEN/pypi/six/1.16.0/json`
by the undo, and the same over https. The Socket bearer is not forwarded
(reqwest drops `Authorization` on another origin), and an API GET's
Referer names the org slug and the purl. pip 26.3, uv 0.11.32 and
`curl -L` send no Referer. With `.referer(false)` in `client_builder()`
(the patch in the entry) every row's store gets `accept`, `user-agent`
and `host` only.

Clean, on the way: a redirect to a signed URL on a closed port prints
neither the signature nor the grant token (plain, `--json`,
`SOCKET_DEBUG=1`); the error names the URL that was asked for, not the one
that refused. A vendored pip scan writes neither the grant token nor the
patch server's origin into the project. `FRONT_TAMPER=1`: a hosted uv scan
pins nothing ("the hosted wheel's metadata could not be fetched"); a
hosted pip scan pins the grant's hash and `pip install -r` then fails its
hash check, which is what the contract's "Python stale-install guard"
describes ("a failed download or sha256 check").
