# clock: socket-patch under a wrong clock (L1665)

No entry before 12-31 11Z had changed the clock (`faketime`, a file dated
in the future). libfaketime: `apt-get update && apt-get install -y
faketime`. With `NO_FAKE_STAT=1` the process and every tool it starts read
the fake clock while files keep their real times, which is a clock that
was changed after the files were written, a restored cache, or a file
server on another clock. `DONT_FAKE_MONOTONIC=1` keeps timeouts honest.

- `clock.py <work> <bench> <cli> <pm>...`: `../onecpu/onecpu.py` with the
  copies `ctl`, `past` (-10 years), `future` (+10 years), `y2040` (past
  the 32-bit limit) and `epoch` (before 1970); eight steps on a hosted
  bench fixture, each compared with `ctl` by exit code, JSON status,
  summary and codes, and a digest of every file. Timestamps are
  normalized first, so a document's own date never counts.
- `agentrows.sh <cli> <work> <tools/rows>`: a real npm project and a
  Python venv (`six`, imported once so a `.pyc` exists) with offline agent
  records (`../stage.py`), through `apply` twice, `vex`, `list` and
  `rollback` twice under the five clocks.

An absolute time is one argument (`faketime '2040-06-01 12:00:00' cmd`);
in a shell variable use a relative one (`faketime -f +14y cmd`).

On 585a105: 21 fixtures at scale 0.1, 168 steps, each equal to `ctl`
under the four clocks (the rollback step ends at the fixtures' made-up
upstream in 18 of 21, in every copy alike). The agent rows are equal too:
the stale `.pyc` goes with the apply and the import is the patched one;
a VEX document carries the clock's date, `1970-01-01T00:00:00Z` before
1970. The code states its skew rules where it compares times
(`is_stale_stage`: "an entry stamped in the future is not stale";
`update/state.rs`: a last check in the future is skew).

Not run: a real TLS host under a wrong clock (the bench's command drops
the proxy), the vendored and real-tool suites, a file server.
