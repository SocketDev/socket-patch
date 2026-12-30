# goworkuse: the `go work use .` remedy

A module under a `go.work` that does not `use` it gets, in agent mode,
"refusing to write `replace …` to go.mod: it has no effect: go.work does
not `use` this module … add this module to go.work (`go work use .`), or
run socket-patch in a module it uses". The 12-30 07Z entry listed the
command as read and not run.

`rows.sh <cli> <work-dir> <../gotools> [plain needs]` (a file proxy, no
network): `outer/go.work` uses `outer/other` alone and `outer/repo` holds
an agent record. `plain`: `other` does not need the patched module;
`needs`: it does. Before, the refusal, the command as printed, `apply`
again, `go run` in both modules, `apply --check`, `vex`, `rollback`.

On 585a105 with go 1.27.5 (12-30 15Z): clean. `apply` exits 1 and writes
nothing; after `go work use .` it exits 0, both modules link the patched
copy (a member's `replace` holds for the workspace), the check and `vex`
pass, and `rollback` puts both back. With `GOWORK=off` in the environment
`apply` patches at once and the check and `vex` agree; without it they say
out of sync and withhold.

Seen: after the refusal `apply --check` ends "Run `socket-patch apply
--cwd …` to regenerate them", which refuses again; the line above it names
`go work use .`. Wording.
