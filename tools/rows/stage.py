#!/usr/bin/env python3
"""Stage offline patch records in <root>/.socket (manifest.json and blobs), from installed files.
usage: stage.py <root> <uuid>=<purl>=<record file key>=<path of the installed file>=<suffix text> ...
`apply --offline`, `vendor --offline` and `rollback --offline` then run with no patch service.
STAGE_VULNS=<json object> is each record's `vulnerabilities` map (default: one made-up advisory)."""
import hashlib, json, os, sys
VULNS = json.loads(os.environ.get("STAGE_VULNS") or '{"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}}')
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
root = sys.argv[1]; sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True)
mpath = os.path.join(sock, "manifest.json")
man = json.load(open(mpath)) if os.path.exists(mpath) else {"patches": {}}
for spec in sys.argv[2:]:
    uuid, purl, key, path, suffix = spec.split("=", 4)
    before = open(path, "rb").read(); after = before + suffix.encode().decode("unicode_escape").encode()
    for b in (before, after): open(os.path.join(sock, "blobs", gsha(b)), "wb").write(b)
    man["patches"][purl] = {"uuid": uuid, "purl": purl, "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
        "files": {key: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
        "vulnerabilities": VULNS,
        "description": "row patch", "license": "MIT", "tier": "free"}
    print(purl, key, gsha(before)[:12], "->", gsha(after)[:12])
json.dump(man, open(mpath, "w"))
