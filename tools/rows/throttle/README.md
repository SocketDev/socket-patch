# The patch API throttled (429 / 503)

Rows for the contract's "Throttling: bounded retry, then a reported
failure" paragraph, run through the CLI against a stand-in (entry
12-29 01Z). Set `SP_BIN` to the built binary.

- `throttleproxy.py <port> <upstream port> <rules file> <log>`: a loopback
  proxy in front of `../hapi.py` or `../cap/hapi_agent.py` that answers
  chosen requests with a status and a `Retry-After`, a number of times or
  always. The rules file is read on every request; the header lists the
  rule syntax (`batch`, `bypkg`, `package`, `view`, `blob`, `orgs`, `any`).
  `GET /__reset` clears the counts. It differs from `../cap/failproxy.py`
  in the status, the header and the count: that one answers 500 always.
- `sp.sh <project> <args>`: the CLI against the proxy (`--api-url`) and the
  upstream (`--patch-server-url`), with `OUT=<prefix>` for the two streams.
  It prints the exit status and the seconds the run took.

The project: `left-pad@1.3.0`, `has-flag@4.0.0`, `is-number@7.0.0`,
installed by npm 10.9.9; the stand-in is `../cap/hapi_agent.py` (it serves
the blobs agent mode downloads).

12-29 01Z, 585a105: clean.

| Row | Result |
|---|---|
| `scan --mode hosted --dry-run --json`, the batch 429 with `Retry-After: 1` once; 503 with no header twice | stdout and stderr byte for byte the clean run's; exit 0; 1.0 s and 1.4 s |
| the batch 429 always, `Retry-After: 0` | 4 requests, `api_batch_failed`, "gave up after 3 retries", exit 1 |
| `SOCKET_API_MAX_RETRIES` `0`, `10`, `11`, `abc`, `-1` | 1, 11, 11, 4 and 4 requests; `0` prints the text without "gave up" |
| `Retry-After` as a date 3 s ahead; a past date; `31`; `1.5`; a 20-digit number | waits 3.1 s; retries at once; final at once ("exceeds the 30 s retry cap"); backs off; backs off (an unreadable header) |
| a pinned project, wet `scan --mode hosted --json`: the reference POST 429 always | `reference_resolve_failed`, exit 1, warning `redirect_withdrawn_check_failed`, lock unchanged |
| the same: one package's patch list 429 always | exit 0, warning `patch_details_failed` for it, the other two pinned again, its pin kept, lock unchanged |
| the same: the batch 429 always; 503 with `Retry-After: 40`; every request 429 | `api_batch_failed`, exit 1 (0.0 s for the 40), lock unchanged |
| `vex --output` on the installed pinned project: one record 429 always | exit 0, 2 statements, the third omitted as `record_unavailable` with the fetch error on stderr |
| the same: every record 503 always | exit 1, the earlier document removed (the contract's stale-doc removal) |
| `show <purl>`, `show <name>`, `show <uuid>`, `--json` and plain | `patch_lookup_failed` or `patch_fetch_failed`, exit 1; never `no_patches` |
| `get <purl>`, `get <name>`, `get <uuid>`, `--mode hosted` | `patch_fetch_failed`, exit 1, nothing written |
| `get <purl> --mode agent`, the blobs 429 always | `partialFailure`, exit 1, the record kept; the next run applies it |

Not run: the 60 s window (three waits of 25 s), a connection reset
while it is opened, the public proxy's routes (the stand-in serves the
org routes only), `list` and `show` on a terminal, vendored mode's own
retry policy.

## The public proxy's routes and the organization lookup (12-29 03Z)

The first of the "Not run" lines above. No token, so the run is on the
proxy's routes (`/patch/batch`, `/patch/by-package/<purl>`, `/patch/view`,
`/patch/package`, `/patch/blob`); and a token with no `--org`, so the run
starts with `GET /v0/organizations`.

- `proxyroutes.py <port> <upstream port> <rules file> <log>`: those routes
  in front of `../cap/hapi_agent.py` (a `/patch/<x>` request goes upstream
  as `/v0/orgs/o/patches/<x>`; the organization lookup is answered here),
  with `throttleproxy.py`'s rules and a sixth field for the body: `throttle`
  (the proxy's error shape), `unsupported` (a legacy proxy's
  `Unsupported endpoint` catch-all), `notconfigured` (the permanent
  `Patch API is not configured`), `reset` (the connection is reset after
  the request is read, which is not a reset while it is opened).
- `spp.sh <project> <args>`: the CLI with `--proxy-url` at it and no token;
  `TOKEN=1` gives a token and no `--org` (`--api-url` at it too).
- `row.sh <label> <rules, ; between lines> <project> <args>`: one row: the
  rules, the run, a digest of both streams, the requests the proxy saw;
  `CMP=<prefix>` compares both streams with an earlier run's.

    python3 ../cap/hapi_agent.py 8793 api.log left-pad@1.3.0 has-flag@4.0.0 is-number@7.0.0 &
    python3 proxyroutes.py 8794 8793 rules.txt proxy.log &
    SP_BIN=<cli> ./row.sh "batch 429 once" "batch * 429 1 1" <project> scan --mode hosted --dry-run --json

12-29 03Z, 585a105, the same project: clean, 34 rows.

| Row | Result |
|---|---|
| `scan --mode hosted --dry-run --json`, the batch 429 with `Retry-After: 1` once; 503 twice | both streams byte for byte the clean run's; exit 0; 6 and 7 requests |
| the batch 429 or 503 always | 4 batch requests, no per-package request, `api_batch_failed` with "gave up after 3 retries", exit 1 |
| a legacy proxy (the batch answers `Unsupported endpoint`) | one batch request, then each package looked up; exit 0, the same three patches |
| the same, one package's lookup 429 once | both streams the same as the legacy clean run |
| the same, one package's lookup 429 always | `partialFailure`, exit 1, `patch_lookup_failed` for it (a `failed` event and the warning), the other two reported |
| the same, every lookup 429 always | `api_batch_failed`, exit 1, 4 requests a package |
| the batch answers `Patch API is not configured` | one batch request (no retry), then the per-package path, exit 0 |
| every request answers it | `api_batch_failed`, exit 1, one request each |
| a project pinned by a wet hosted scan, then wet scans: the reference POST 429 always or not configured; one patch list 429 always; the batch 429 always; the legacy path with one lookup 429 always; everything not configured | exit 1 and 1, 0, 1, 1, 1, with the codes of the org routes' rows above (`reference_resolve_failed` and `redirect_withdrawn_check_failed`; `patch_details_failed`; `api_batch_failed`; `patch_lookup_failed`; `api_batch_failed`); the lock byte for byte the pinned one and `git status` empty after each |
| a token and no `--org`: the organization lookup 429 with `Retry-After: 1` once | both streams the same as the clean run on the org routes |
| the lookup 429 always; 503 with `Retry-After: 40` | 4 lookups, or 1; then the proxy's routes with no `Authorization` header; exit 0; `api_auth_fallback` in `warnings[]` and the same sentence on stderr, naming the exhausted retry or the cap |
| the same, plain; `--silent` | the warning first on stderr; nothing under `--silent` ("Errors only") |
| `show <purl>` and `show <uuid>`, the list or the view 429, 503 or not configured | `patch_lookup_failed` or `patch_fetch_failed`, exit 1; one request for the permanent 503, four for the others |
| `get <purl>` and `get <uuid> --mode hosted`, the same | `patch_fetch_failed`, exit 1, `git status` empty |
| `get <uuid> --mode agent`, the blob 429 always | `partialFailure`, exit 1, one blob request (blob downloads do not retry: #676, the contract's sentence), the record kept |

Not run: a paid patch behind the fallback (the stand-in's patches are
free), vendored mode on the proxy's routes, any ecosystem but npm, a reset
while a connection is opened (core `tests/api_retry_e2e.rs` has it over
TLS; a mutant of it is killed there: `../svcmut/`).
