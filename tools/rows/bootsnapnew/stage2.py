#!/usr/bin/env python3
"""Stage one offline agent record with several files. usage: stage2.py <project> <purl> <key>=<before file|->=<after file> ...
`-` marks a file the patch adds (an empty beforeHash)."""
import hashlib, json, os, sys
proj, purl = sys.argv[1:3]
uuid = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"
def g(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
os.makedirs(os.path.join(proj, ".socket/blobs"), exist_ok=True)
files = {}
for spec in sys.argv[3:]:
    key, bf, af = spec.split("=")
    after = open(af, "rb").read()
    open(os.path.join(proj, ".socket/blobs", g(after)), "wb").write(after)
    if bf == "-":
        files[key] = {"beforeHash": "", "afterHash": g(after)}
    else:
        before = open(bf, "rb").read()
        open(os.path.join(proj, ".socket/blobs", g(before)), "wb").write(before)
        files[key] = {"beforeHash": g(before), "afterHash": g(after)}
m = {"patches": {purl: {"uuid": uuid, "exportedAt": "2026-01-01T00:00:00Z", "files": files,
  "vulnerabilities": {"GHSA-xxxx-probe-0002": {"cves": ["CVE-2026-3333"], "summary": "s", "severity": "high", "description": "d"}},
  "description": "probe", "license": "MIT", "tier": "free"}}}
json.dump(m, open(os.path.join(proj, ".socket/manifest.json"), "w"), indent=2)
