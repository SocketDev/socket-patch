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
