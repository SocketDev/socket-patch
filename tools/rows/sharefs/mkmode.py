#!/usr/bin/env python3
"""mkmode.py <root> [content|perms|nomode] [mode]
A hand-made npm project with one installed package and one staged agent record whose file
entry carries a `mode` (default "0644"): `content` changes the file's bytes too, `perms`
leaves them (beforeHash == afterHash), `nomode` is the control without a `mode`."""
import hashlib, json, os, sys
root = sys.argv[1]; kind = sys.argv[2] if len(sys.argv) > 2 else "content"
mode = sys.argv[3] if len(sys.argv) > 3 else "0644"
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
pkg = os.path.join(root, "node_modules", "alpha"); os.makedirs(pkg, exist_ok=True)
json.dump({"name": "moderow", "version": "1.0.0", "dependencies": {"alpha": "1.0.0"}}, open(os.path.join(root, "package.json"), "w"))
json.dump({"name": "alpha", "version": "1.0.0", "main": "index.js"}, open(os.path.join(pkg, "package.json"), "w"))
before = b"module.exports = 'upstream';\n"
after = before if kind == "perms" else b"module.exports = 'patched';\n"
open(os.path.join(pkg, "index.js"), "wb").write(before)
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
for b in (before, after): open(os.path.join(sock, "blobs", gsha(b)), "wb").write(b)
entry = {"beforeHash": gsha(before), "afterHash": gsha(after)}
if kind != "nomode": entry["mode"] = mode
man = {"patches": {"pkg:npm/alpha@1.0.0": {
    "uuid": "11111111-1111-4111-8111-111111111111", "purl": "pkg:npm/alpha@1.0.0",
    "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {"package/index.js": entry},
    "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w"))
