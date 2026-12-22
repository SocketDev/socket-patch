#!/usr/bin/env python3
"""mkmanifest.py <dir> <n>: after `mk.py <dir> <n>`, an agent manifest with one record for each npm, PyPI and gem
package of the project (3n records, one file each) and the blobs for both sides, so `apply --offline` has 3n
installed packages to patch. Prints the number of records."""
import hashlib, json, os, sys
root, n = os.path.abspath(sys.argv[1]), int(sys.argv[2]); p = os.path.join(root, "proj")
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
patches = {}
def rec(purl, key, body, i):
    after = body + b"# patched\n"
    for b in (body, after):
        path = f"{p}/.socket/blobs/{gsha(b)}"; os.makedirs(os.path.dirname(path), exist_ok=True); open(path, "wb").write(b)
    patches[purl] = {"uuid": "%08x-1111-4111-8111-111111111111" % i, "exportedAt": "2026-01-01T00:00:00Z",
        "files": {key: {"beforeHash": gsha(body), "afterHash": gsha(after)}},
        "vulnerabilities": {"GHSA-aaaa-bbbb-%04d" % (i % 10000): {"cves": [], "summary": "s", "severity": "high", "description": "d"}},
        "description": "row patch", "license": "MIT", "tier": "free"}
for i in range(n):
    rec(f"pkg:npm/npk{i}@1.0.0", "package/index.js", b"module.exports=1\n", i)
    rec(f"pkg:pypi/pyk{i}@1.0.0", f"pyk{i}/__init__.py", b"x=1\n", n + i)
    rec(f"pkg:gem/gmk{i}@1.0.0", f"lib/gmk{i}.rb", b"X=1\n", 2 * n + i)
open(f"{p}/.socket/manifest.json", "w").write(json.dumps({"patches": patches}))
print(len(patches))
