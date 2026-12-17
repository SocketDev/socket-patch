#!/usr/bin/env python3
"""sum.py <tool dir>: summarize the four rows and diff the end states."""
import json, sys, collections, os, subprocess, re
d = sys.argv[1]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
for r in ("s1", "s2", "f", "g", "n"):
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
tree_diff("w2", "wf", "s2 vs fresh scan of the replacement")
tree_diff("wg", "w0", "g vs pristine")
tree_diff("w-n", "wf", "n vs fresh scan of the newer patch")
