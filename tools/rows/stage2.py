#!/usr/bin/env python3
"""stage2.py <root> <purl> <uuid> <pkgdir> <relfile>...: one offline record over several installed files (suffix '// patched\n')."""
import hashlib, json, os, sys
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
root, purl, uuid, pkgdir = sys.argv[1:5]
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
files = {}
for rel in sys.argv[5:]:
    before = open(os.path.join(pkgdir, rel), "rb").read(); after = before + b"// patched\n"
    for b in (before, after): open(os.path.join(sock, "blobs", gsha(b)), "wb").write(b)
    files["package/" + rel] = {"beforeHash": gsha(before), "afterHash": gsha(after)}
man = {"patches": {purl: {"uuid": uuid, "purl": purl, "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
    "files": files, "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w"))
