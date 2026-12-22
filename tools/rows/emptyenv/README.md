# Every SOCKET_* variable set to the empty string

`rows.py <cli> <work-dir> <names-file> [value]` (L1138). One variable at a
time under eight offline commands (`list`, `scan`, `apply`, `apply --check`,
`vex`, `rollback`, `repair`, `get <uuid>`) in a fresh `git init` project
that holds one agent record with no blob. A row is printed when the exit
status or the output differs from the run with the variable unset ("An
empty env value is unset", the contract).

The names file, one per line:

```
grep -o '`SOCKET_[A-Z_0-9]*`' crates/socket-patch-cli/CLI_CONTRACT.md docs/*.md | sed 's/.*`\(SOCKET_[A-Z_0-9]*\)`/\1/' | sort -u
grep -rhno 'SOCKET_[A-Z_0-9]\{3,\}' crates/socket-patch-cli/src crates/socket-patch-core/src --include=*.rs | sed 's/^[0-9]*://' | sort -u
```

On 585a105: 94 documented names and 112 names from the sources, 0 rows
differ. `SOCKET_NO_SOCKET_YML` is the one clap binding missing from
`LOCAL_ARG_ENV_VARS`; its parser reads an empty value as false, so nothing
shows.
