#!/usr/bin/env python3
"""memshow.py <result.json>: each project root the in-memory engine found,
what it rewrote there and what it skipped."""
import json, sys
d = json.load(open(sys.argv[1]))
for p in d.get("projects", []):
    r = p.get("redirect") or {}
    print("  root %-12r redirected=%s rewrittenFiles=%s pinned=%s skipped=%s refusal=%s" % (
        p.get("root"), r.get("redirected"), r.get("rewrittenFiles"),
        [x["purl"].split("/")[-1] for x in r.get("patches", []) if x.get("action") == "pinned"],
        [(x.get("purl", "").split("/")[-1], x.get("code") or x.get("reason")) for x in r.get("skipped", [])],
        (p.get("error") or r.get("error") or r.get("refusal"))))
cf = d.get("changedFiles") or []
print("  changedFiles:", sorted(cf.keys()) if isinstance(cf, dict) else sorted((f.get("path") if isinstance(f, dict) else f) for f in cf), " run warnings:", [w.get("code") for w in d.get("warnings", [])])
