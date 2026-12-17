# An embedded `--vex` over the document an earlier run left

A failed `apply`, `scan` or `vendor` with `--vex` removes the OpenVEX
document a previous run left at the path (#2315, fixed in #2901). These
rows put a day-1 document at the path, change the project, run one host
command over it and compare what is at the path with a standalone `vex` of
the tree the run leaves.

- `agent_rows.py <cli> <work-root> [state...]`: an agent-mode npm project
  staged offline the way the CLI's `e2e_embedded_vex` suite stages it,
  19 states (the patch reverted, another build, the package gone, the
  manifest empty, missing or unreadable, the blob gone, after `rollback`
  and `remove`, a bumped version) by 13 commands. A row is flagged when a
  failed run leaves the day-1 bytes, when an exit-0 run leaves them and
  the oracle disagrees, or when it writes other statements than the
  oracle's.
- `vexwd.sh <tool> <api-port> <patch-port>`: `../update/wd.sh` with
  `--vex` on every row of one hosted bench fixture, plus `apply --vex`
  over the first scan's tree. Set `W`, `BENCH`, `SP_BIN` and `FLIP` (the
  path of `../update/flip.py`).
- `vexsum.py <tool dir>...`: one line per row.

A hosted scan attests the pins it confirmed from their records
(`vex_hosted_unverified`), so on a tree nobody reinstalled the standalone
`vex` fails where the scan's own `--vex` writes a statement. `vexsum.py`
marks those rows `DIFFERS`; that is the contract, not a finding. In `gone`
mode `flip.py` withdraws a pin at the reference endpoint and still serves
its record, so a withdrawn pin that stays is attested wherever nothing
installed contradicts it. What the patch service answers for the record of
a withdrawn patch was not seen.
