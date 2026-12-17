#!/usr/bin/env python3
"""sumg.py <tool dir>: summarize getrows.sh's rows and diff the end states."""
import json, sys, collections, subprocess
d = sys.argv[1]
for r in ("g0", "gp", "gu", "gd"):
    try:
        e = json.load(open(f"{d}/{r}.json"))
    except Exception as x:
        print(f"  {r}: no json ({x}); stderr: {open(f'{d}/{r}.err').read()[:300]!r}")
        continue
    ev = collections.Counter((v.get("action"), v.get("errorCode") or v.get("reason"), (v.get("uuid") or "")[:2]) for v in e.get("events", []))
    wn = collections.Counter(w.get("code") for w in e.get("warnings", []))
    print(f"  {r}: {e.get('status')} events={dict(ev)} warnings={dict(wn)}" + (f" error={e.get('error')}" if e.get('error') else ""))
def tree_diff(a, b, label):
    out = subprocess.run(["diff", "-rq", "--no-dereference", f"{d}/{a}/project", f"{d}/{b}/project"],
                         capture_output=True, text=True).stdout.strip().splitlines()
    out = [l.replace(d + "/", "") for l in out]
    print(f"  {label}: {len(out)} differing paths")
    for l in out[:12]:
        print("     ", l[:230])
tree_diff("w-g0", "w1", "g0 (get on pristine) vs first scan")
tree_diff("w-gp", "wfb", "gp (get purl over old pin) vs fresh scan of the newer patch")
tree_diff("w-gu", "wfb", "gu (get new uuid over old pin) vs fresh scan of the newer patch")
tree_diff("w-gd", "w1", "gd (get old uuid over new pin) vs first scan")
