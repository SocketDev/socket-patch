#!/usr/bin/env python3
"""sumb.py <tool dir>: summarize wdb.sh's rows and diff the end states."""
import json, sys, collections, subprocess
d = sys.argv[1]
for r in ("s1", "fb", "nb", "nb2", "s2b"):
    try:
        e = json.load(open(f"{d}/{r}.json"))
    except Exception as x:
        print(f"  {r}: no json ({x}); stderr: {open(f'{d}/{r}.err').read()[:300]!r}")
        continue
    ev = collections.Counter((v.get("action"), v.get("errorCode") or v.get("reason")) for v in e.get("events", []))
    wn = collections.Counter(w.get("code") for w in e.get("warnings", []))
    print(f"  {r}: {e.get('status')} events={dict(ev)} warnings={dict(wn)}")
def tree_diff(a, b, label):
    out = subprocess.run(["diff", "-rq", "--no-dereference", f"{d}/{a}/project", f"{d}/{b}/project"],
                         capture_output=True, text=True).stdout.strip().splitlines()
    out = [l.replace(d + "/", "") for l in out]
    print(f"  {label}: {len(out)} differing paths")
    for l in out[:12]:
        print("     ", l[:230])
tree_diff("w1", "wfb", "(control) first scan vs fresh scan of the newer patch")
tree_diff("w-nb", "wfb", "nb vs fresh scan of the newer patch")
tree_diff("w-nb2", "w-nb", "nb2 vs nb")
tree_diff("w-s2b", "wfb", "s2b vs fresh scan of the newer patch")
