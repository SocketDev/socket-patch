# Two builds of the CLI, row by row

For merges that claim no change in behavior (the indexing, borrowing and
"parse once" merges): build the commit before them and `main`, run both
over the same projects and compare each row's exit code, output and the
whole tree it leaves. A difference is a lead, not a finding: fixes merged
between the two commits differ on purpose.

- `twobin.py <bench> <flip.py> <cli-a> <cli-b> <work-root> <base-port>
  [tool...]`: every hosted bench fixture (or the ones named), 14 rows each:
  a first scan, a rescan, the four update rows of `../update/`, two dry
  runs, `list`, `rollback`, `vex`, `apply` and a vendored dry run. `SCALE`
  sets the fixture's scale (0.02: one patched package, 0.2: about a
  dozen). Calibrate with one binary as both: every row must be `same`.
- `realtwo.py <hapi.py> <cli-a> <cli-b> <projects-root> <work-root> <port>
  <label>... -- <name@version>...`: projects a real npm-family tool
  locked (`<projects-root>/<label>/proj`), against `../hapi.py`, in the
  modes of `MODES` (default `vendored hosted agent`; `hapi.py` serves no
  blobs, so agent rows fail the same way in both builds): the scan, a
  rescan, a dry run, `list`, `vex`, a newer patch, the undo, a scan after
  it.

Both ignore order (a JSON envelope's lists are sorted, other output is
compared as sorted lines) and a record's own write time: the CLI orders
some lists by a hash map, so two runs of one binary differ in order. The
names a folded warning samples ("… and 6 more like these: …") still vary
from run to run and show as a `stderr` difference on the `vx` row.

`../schemarows.py <cli> <schema.json> <work-dir>` is beside these: the
selection filter's published JSON Schema against the parser, over 635
files.
