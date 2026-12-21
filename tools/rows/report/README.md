# `report` against a stand-in endpoint

`srv.py <port> <status> <log>` answers every request with `<status>` and
appends the request (path, `Authorization`, body) to `<log>` as one JSON
line. `socket-patch report <uuid> --proxy-url http://127.0.0.1:<port>`
posts to `/patch/telemetry` there; a UUID needs no project.

12-21 07Z on 585a105, eleven rows, all right: a 200 (human, `--json`,
`--silent`), a 500 and a closed port (exit 1, `report_not_sent`),
`--offline` (exit 1, `offline_unsupported`), `--dry-run` with and without
`--offline` (exit 0, nothing sent), a name the project does not hold
(`patch_not_found`). The message is sent on one line with a URL's
credential and the home directory redacted, and printed as sent.
