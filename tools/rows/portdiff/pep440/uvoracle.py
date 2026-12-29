#!/usr/bin/env python3
"""For each clauses<TAB>version pair, ask uv whether a requirement with those
clauses resolves to the one wheel of that version. Writes clauses<TAB>version<TAB>yes|no."""
import os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
root, venv = sys.argv[1], sys.argv[2]
pairs = [l.rstrip("\n").split("\t") for l in open(os.path.join(root, "pairs.tsv"))]
env = dict(os.environ, UV_NO_CONFIG="1", UV_OFFLINE="1")
def ask(pair):
    clauses, version = pair
    r = subprocess.run(
        [os.environ.get("UV_BIN", "uv"), "pip", "install", "--dry-run", "--no-deps", "--no-index", "--prerelease", "allow",
         "--find-links", os.path.join(root, "links", version), "--python", venv,
         f"sp-oracle-pkg{clauses}"],
        capture_output=True, text=True, env=env)
    if r.returncode == 0 and "sp-oracle-pkg==" in r.stderr + r.stdout:
        return "yes"
    if "No solution found" in r.stderr or "no versions of sp-oracle-pkg" in r.stderr.lower():
        return "no"
    return "error:" + r.stderr.strip().splitlines()[-1][:120] if r.stderr.strip() else "error"
with ThreadPoolExecutor(8) as ex:
    res = list(ex.map(ask, pairs))
with open(os.path.join(root, os.environ.get("UV_OUT", "uv.tsv")), "w") as f:
    for (c, v), r in zip(pairs, res):
        f.write(f"{c}\t{v}\t{r}\n")
import collections
print(collections.Counter(r.split(":")[0] for r in res))
