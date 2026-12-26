# A `remove` that matches several records, one of which cannot be restored (entry 12-26 07Z, #2942)

`remove <name>` and `remove pkg:<type>/<name>` select every version of a package. The in-place
rollback restores them one by one, so a failure in one leaves the others restored; `remove` then
keeps every record and, on `main`, prints an envelope with no event.

- `mk.sh <dir>` (`BIN`): a real npm project with six versions of `ms` in eight copies, one
  offline record each, applied.
- `rows.sh <tree> <work dir>` (`BIN`, `FAIL=edit|immutable|blob`): five `--json` forms and the
  plain one on fresh copies, each with the status, the events by action, the summary, the
  records left and the copies still patched; then `apply --check`.

12-26 on 585a105, `FAIL=edit` and `FAIL=immutable`: `remove ms`, `remove pkg:npm/ms` and
`--preserve-state` give `events: []`, 6 records, 1 of 8 copies patched; `rollback ms` gives
7 `rolledBack`, 1 `failed`, 5 `removed`, 1 record. `--dry-run` writes nothing. `FAIL=blob`: the
gate stops both commands with 8 of 8 patched. With the fix beside the entry `remove` reports
7 `rolledBack` and 1 `failed` and its message counts the packages left unpatched.

For the order of the events (#3098) use `../order/repeat.sh 6 <tree> <label> remove ms --offline --json`.
