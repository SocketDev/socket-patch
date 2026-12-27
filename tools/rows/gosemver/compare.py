#!/usr/bin/env python3
"""Reads go.out, rs.out and valid.out in the current directory: the pairs where core and Go disagree, by whether
Go calls each side a canonical module version, valid but not canonical (v1, v1.2), or invalid."""
import collections
val = {}
for l in open("valid.out", encoding="utf-8"):
    v, ok, canon = l.rstrip("\n").split("\t")
    val[v] = (ok == "true", canon == "true")
go = [l.rstrip("\n").split("\t") for l in open("go.out", encoding="utf-8")]
rs = [l.rstrip("\n").split("\t") for l in open("rs.out", encoding="utf-8")]
kind = lambda v: "canonical" if val[v][1] else ("valid" if val[v][0] else "invalid")
diff = [(g[0], g[1], g[2], r[2]) for g, r in zip(go, rs) if g != r]
print("inputs", len(val), "| canonical", sum(k[1] for k in val.values()), "| invalid", sum(not k[0] for k in val.values()))
print("pairs", len(go), "| differences", len(diff))
print(collections.Counter(tuple(sorted((kind(d[0]), kind(d[1])))) for d in diff))
big = lambda v: any(len(p) >= 20 and p.isdigit() for p in v.lstrip("v").split("-")[0].split("+")[0].split("."))
cc = [d for d in diff if val[d[0]][1] and val[d[1]][1]]
print("both canonical:", len(cc), "| of those with no number of 20 digits or more:", len([d for d in cc if not big(d[0]) and not big(d[1])]))
for d in [d for d in cc if not big(d[0]) and not big(d[1])][:20]: print("  ", d)
