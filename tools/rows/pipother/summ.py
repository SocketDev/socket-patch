#!/usr/bin/env python3
"""Reads a socket-patch --json envelope on stdin; prints its status, the
non-zero counts, the event and warning codes, and each warning's text."""
import json, sys
try:
    d = json.load(sys.stdin)
except Exception as e:
    print("not json:", e)
    sys.exit()
ev = ["%s:%s" % (e.get("action"), e.get("errorCode") or "-") for e in d.get("events", [])]
w = ["warning:%s" % x.get("code") for x in d.get("warnings", [])]
err = d.get("error") or {}
print(d.get("status"), {k: v for k, v in (d.get("summary") or {}).items() if v}, ev + w, err.get("code") or "")
for x in d.get("warnings", []):
    print("      warning", x.get("code"), "|", (x.get("detail") or "")[:300])
for e in d.get("events", []):
    if e.get("error"):
        print("      event", e.get("errorCode"), "|", str(e.get("error"))[:400])
