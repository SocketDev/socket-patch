#!/usr/bin/env python3
"""stagejar.py <project root> <purl> <jar path> [uuid]: stage an offline agent record
(.socket/manifest.json and blobs) whose patched jar is the installed jar plus one member,
SOCKET_PATCHED.txt. `apply --offline`, `vex --offline` and `rollback --offline` then run
with no patch service. STAGE_VULNS=<json object> is the record's `vulnerabilities` map."""
import hashlib, io, json, os, sys, zipfile
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
root, purl, jar = sys.argv[1:4]
uuid = sys.argv[4] if len(sys.argv) > 4 else "ffffffff-0000-4000-8000-000000000001"
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
before = open(jar, "rb").read(); buf = io.BytesIO(before)
with zipfile.ZipFile(buf, "a") as z: z.writestr("SOCKET_PATCHED.txt", "patched\n")
after = buf.getvalue()
for b in (before, after): open(os.path.join(sock, "blobs", gsha(b)), "wb").write(b)
key = "package/" + os.path.basename(jar)
man = {"patches": {purl: {"uuid": uuid, "purl": purl, "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT",
  "exportedAt": "2026-01-01T00:00:00Z", "files": {key: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
  "vulnerabilities": json.loads(os.environ.get("STAGE_VULNS") or '{"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}}'),
  "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w"), indent=1)
print(purl, key, gsha(before)[:12], "->", gsha(after)[:12])
