#!/usr/bin/env python3
"""disj<TAB>a<TAB>b lines with a brute-force answer: does any release on a
dense grid satisfy both clauses (packaging, release versions only)?"""
import itertools, sys
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version
vals = ["3", "3.8", "3.9", "3.9.0", "3.9.1", "3.10", "3.10.0", "3.11", "3.12.4", "3.13", "4", "4.0", "2.7", "3.9.18", "3.09"]
clauses = []
for v in vals:
    for op in ["<", "<=", ">", ">=", "==", "!="]:
        clauses.append(op + v)
    if "." in v:
        clauses.append("~=" + v)
    clauses += ["==" + v + ".*", "!=" + v + ".*"]
grid = set()
for major in (2, 3, 4, 5):
    grid.add(Version(str(major)))
    for minor in list(range(0, 16)):
        grid.add(Version(f"{major}.{minor}"))
        for micro in (0, 1, 2, 17, 18, 19):
            grid.add(Version(f"{major}.{minor}.{micro}"))
            grid.add(Version(f"{major}.{minor}.{micro}.1"))
grid = sorted(grid)
sat = {}
for c in clauses:
    try:
        s = SpecifierSet(c)
        sat[c] = frozenset(v for v in grid if s.contains(v, prereleases=True))
    except InvalidSpecifier:
        sat[c] = None
with open(sys.argv[1], "w") as f, open(sys.argv[2], "w") as o:
    for a, b in itertools.product(clauses, clauses):
        f.write(f"disj {a}\t{b}\n")
        if sat[a] is None or sat[b] is None:
            ans = "invalid"
        else:
            ans = "overlap" if sat[a] & sat[b] else "disjoint-on-grid"
        o.write(f"disj {a}\t{b}\t{ans}\n")
print(len(clauses), "clauses", len(grid), "grid versions")
