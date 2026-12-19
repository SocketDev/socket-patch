#!/usr/bin/env python3
"""Stage an offline agent record whose patch rewrites the package's own package.json.
usage: stage_dep.py <project-root> <installed package dir> <purl> '<dependencies json>' '<line prepended to index.js>'
The record patches package/package.json (dependencies merged; null drops one) and package/index.js."""
import hashlib, json, os, sys
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
root, pkgdir, purl, deps, line = sys.argv[1:6]
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
files = {}
pj = open(os.path.join(pkgdir, "package.json"), "rb").read(); doc = json.loads(pj)
d = dict(doc.get("dependencies") or {})
for k, v in json.loads(deps).items():
    if v is None: d.pop(k, None)
    else: d[k] = v
doc["dependencies"] = d
pj2 = (json.dumps(doc, indent=2) + "\n").encode()
ix = open(os.path.join(pkgdir, "index.js"), "rb").read(); ix2 = line.encode() + b"\n" + ix
for key, (b, a) in {"package/package.json": (pj, pj2), "package/index.js": (ix, ix2)}.items():
    for x in (b, a): open(os.path.join(sock, "blobs", gsha(x)), "wb").write(x)
    files[key] = {"beforeHash": gsha(b), "afterHash": gsha(a)}
man = {"patches": {purl: {"uuid": "a0000000-1111-4111-8111-000000000000", "purl": purl, "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT",
    "exportedAt": "2026-01-01T00:00:00Z", "files": files,
    "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w"))
print("staged", purl, list(files))
