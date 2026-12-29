#!/usr/bin/env python3
"""Write pairs.tsv (clauses<TAB>version) and one find-links dir per version."""
import os, sys, zipfile, itertools
out = sys.argv[1]
versions = """0.9 0.9.post3 1.0.dev0 1.0.dev1 1.0a1.dev1 1.0a1 1.0a1.post1.dev2 1.0a1.post1 1.0a2 1.0b2 1.0rc1 1.0rc1.post1 1.0rc2
1 1.0 1.0.0 1.0.0.0 1.0+local 1.0+local.2 1.0.post0 1.0.post1.dev0 1.0.post1 1.0.post1+local 1.0.post2.dev1 1.0.post2 1.0.0.1 1.0.1.dev0 1.0.1rc1 1.0.1 1.0.2
1.0.9 1.0.10 1.1.dev0 1.1a1 1.1 1.1.post1 1.9 1.10 1.10.1 2.dev1 2.0.dev1 2.0a1 2.0rc1 2 2.0 2.0.post1 2.1 3.0
1!0.5 1!1.0 0!1.0""".split()
bounds = """0.9 1 1.0 1.0.0 1.0.0.0 1.0.dev0 1.0.dev1 1.0a1 1.0a1.dev1 1.0a1.post1 1.0a1.post1.dev2 1.0b2 1.0rc1 1.0rc1.post1 1.0.post0 1.0.post1 1.0.post1.dev0 1.0.post2
1.0.1 1.0.1.dev0 1.0.1rc1 1.0.9 1.0.10 1.1 1.1.dev0 1.1a1 1.1.post1 1.9 1.10 2 2.0 2.0.dev1 2.0rc1 2.0.post1 3""".split()
ops = ["==", "!=", "~=", "<=", ">=", "<", ">"]
clauses = []
for op in ops:
    for b in bounds:
        if op == "~=" and "." not in b:
            continue
        clauses.append(op + b)
for w in ["0.*", "1.*", "1.0.*", "1.0.0.*", "1.0.1.*", "1.1.*", "1.10.*", "2.*", "2.0.*"]:
    clauses += ["==" + w, "!=" + w]
clauses += [">=1.0,<2.0", ">=1.0,<2", ">1.0,<2.0", ">=1.0rc1,<1.1", ">=1.0,!=1.0.1,<1.1", "~=1.0,!=1.0.*",
            ">=1.0.dev0,<1.0", ">=0.9,<1.0", ">0.9,<=1.0", ">=1.0,<1.0.post2", ">=1.0.post1,<2.0.dev1", "==1.*,<1.10", "!=1.0,>=1.0", ">=1,<3"]
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "pairs.tsv"), "w") as f:
    for c in clauses:
        for v in versions:
            f.write(f"{c}\t{v}\n")
for v in versions:
    d = os.path.join(out, "links", v)
    os.makedirs(d, exist_ok=True)
    whl = os.path.join(d, f"sp_oracle_pkg-{v}-py3-none-any.whl")
    di = f"sp_oracle_pkg-{v}.dist-info"
    with zipfile.ZipFile(whl, "w") as z:
        z.writestr("sp_oracle_pkg/__init__.py", "")
        z.writestr(f"{di}/METADATA", f"Metadata-Version: 2.1\nName: sp-oracle-pkg\nVersion: {v}\n")
        z.writestr(f"{di}/WHEEL", "Wheel-Version: 1.0\nGenerator: scratch\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr(f"{di}/RECORD", "")
print(len(clauses), "clauses", len(versions), "versions")
