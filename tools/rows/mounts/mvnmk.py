#!/usr/bin/env python3
"""mk.py <dir> <sidecars: both|none|stale>: a plain Maven project, a local repository holding com.example:lib:2.0
(pom and jar) with or without checksum files, and a manifest that patches the pom (a leaf record)."""
import hashlib, json, os, sys, zipfile, io
root, kind = sys.argv[1], sys.argv[2]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
proj = os.path.join(root, "proj"); m2 = os.path.join(root, "m2"); d = os.path.join(m2, "com/example/lib/2.0")
os.makedirs(os.path.join(proj, ".socket/blobs")); os.makedirs(d); os.makedirs(os.path.join(root, "home"))
open(os.path.join(proj, "pom.xml"), "w").write("<project><modelVersion>4.0.0</modelVersion><groupId>com.x</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.0</version></dependency></dependencies></project>\n")
PRISTINE = b"<project><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.0</version></project>\n"
PATCHED = b"<project><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.0</version><!-- socket --></project>\n"
open(os.path.join(d, "lib-2.0.pom"), "wb").write(PRISTINE)
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z: z.writestr("com/example/Lib.class", b"\xca\xfe\xba\xbe not a class")
open(os.path.join(d, "lib-2.0.jar"), "wb").write(buf.getvalue())
open(os.path.join(d, "_remote.repositories"), "w").write("#NOTE: This is a Maven Resolver internal implementation file, its format can be changed without prior notice.\nlib-2.0.jar>central=\nlib-2.0.pom>central=\n")
if kind in ("both", "stale"):
    body = PRISTINE if kind == "both" else b"another pom\n"
    open(os.path.join(d, "lib-2.0.pom.sha1"), "w").write(hashlib.sha1(body).hexdigest())
    open(os.path.join(d, "lib-2.0.pom.md5"), "w").write(hashlib.md5(body).hexdigest())
    open(os.path.join(d, "lib-2.0.jar.sha1"), "w").write(hashlib.sha1(buf.getvalue()).hexdigest())
for b in (PRISTINE, PATCHED): open(os.path.join(proj, ".socket/blobs", gsha(b)), "wb").write(b)
json.dump({"patches": {"pkg:maven/com.example/lib@2.0": {"uuid": "7c1e0c2d-7b4e-4c1a-9f0e-2a3b4c5d6e7f", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {"package/lib-2.0.pom": {"beforeHash": gsha(PRISTINE), "afterHash": gsha(PATCHED)}},
    "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "pom fixture", "license": "MIT", "tier": "free"}}}, open(os.path.join(proj, ".socket/manifest.json"), "w"), indent=2)
