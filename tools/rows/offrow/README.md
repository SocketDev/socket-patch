# The on/off switches of the environment, by what leaves the machine

Three functions read an on/off variable: the flag parser
(`parse_bool_flag`: `1`, `true`, `yes`, `on`, `y`, `t`, any case), core's
`truthy` (the same words) and core's `env_flag` (exactly `1` or `true`),
which reads `SOCKET_OFFLINE`, `SOCKET_DEBUG` and
`SOCKET_ALLOW_VENDORED_IN_BAZEL`. Each command mirrors its parsed flags
into the environment as `1` before core runs. These rows ask whether any
spelling gets past that (entry 12-27 01Z).

- `sink.py <port> <log>`: answers every request 404 and logs it.
- `offrows.sh <cli> <base project> <sink-url> <sink-log>`: twelve commands
  under `SOCKET_OFFLINE` in eight spellings and under `--offline`, with the
  API, the proxy, the patch server, the npm registry and the update check
  all pointed at the sink, telemetry on and the update-check state removed
  before each row. The base is an npm project with one staged record
  (`../stage.py`). `ROWS='list apply'` runs some.
- `telrows.sh <cli> <base project> <sink-url> <sink-log>`: each documented
  way to turn telemetry off, and the values documented as "not off", over
  four commands; counts the telemetry posts.

On 585a105: 108 offline rows send no request (the twelve online controls
send two to five each); 80 telemetry rows match `docs/configuration.md`.
