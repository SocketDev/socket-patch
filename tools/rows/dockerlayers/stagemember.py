#!/usr/bin/env python3
"""stagemember.py <project root> <purl> <jar path> <member> [uuid]: stage a record
(.socket/manifest.json and the after blob) that changes one member of an installed jar by
appending a marker line, the form the vendored Maven and Gradle suites stage. The suites'
stand-in for the patch service then packs the vendored artifact from the installed jar."""
import hashlib, json, os, sys, zipfile
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
root, purl, jar, member = sys.argv[1:5]
uuid = sys.argv[5] if len(sys.argv) > 5 else "5e6f7081-92a3-4b4c-8d5e-6f708192a3b4"
before = zipfile.ZipFile(jar).read(member)
after = before + b"\nSOCKET-PATCHED " + uuid.encode() + b"\n"
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
open(os.path.join(sock, "blobs", gsha(after)), "wb").write(after)
man = {"patches": {purl: {"uuid": uuid, "exportedAt": "2026-01-01T00:00:00Z",
  "files": {member: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
  "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
  "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w"), indent=1)
print(purl, member, gsha(before)[:12], "->", gsha(after)[:12])
