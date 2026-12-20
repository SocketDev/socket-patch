#!/usr/bin/env python3
"""Stage one offline agent record whose patched file is a given file.
usage: stage_file.py <root> <uuid> <purl> <record file key> <installed file> <patched file>"""
import hashlib, json, os, sys
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
root, uuid, purl, key, installed, patched = sys.argv[1:7]
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
before = open(installed, "rb").read(); after = open(patched, "rb").read()
for b in (before, after): open(os.path.join(sock, "blobs", gsha(b)), "wb").write(b)
man = {"patches": {purl: {"uuid": uuid, "purl": purl, "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {key: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
    "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w"))
print(purl, key, gsha(before)[:12], "->", gsha(after)[:12])
