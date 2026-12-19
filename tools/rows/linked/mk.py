#!/usr/bin/env python3
"""An offline agent-mode npm project whose `.socket/blobs` is a real
directory or a link to a directory outside the project.

usage: mk.py <dir> [real|linked|entry]
  real    .socket/blobs is a directory (the control)
  linked  .socket/blobs -> <dir>/../shared-blobs, which also holds two
          blobs of "another project" and a README
  entry   .socket/blobs is real; the after blob is a link to a file in
          <dir>/../shared-blobs
Writes <dir>/app (the project) and <dir>/shared-blobs.
"""
import hashlib, json, os, sys

def git_sha256(b):
    return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()

base, kind = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "real")
app = os.path.join(base, "app")
shared = os.path.join(base, "shared-blobs")
os.makedirs(os.path.join(app, "node_modules/left-pad"), exist_ok=True)
os.makedirs(shared, exist_ok=True)
ORIG = b"module.exports = function leftPad(s, n) { return s; };\n"
PATCHED = ORIG + b"// SOCKET_PATCHED\n"
json.dump({"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}},
          open(os.path.join(app, "package.json"), "w"), indent=2)
json.dump({"name": "left-pad", "version": "1.3.0", "main": "index.js"},
          open(os.path.join(app, "node_modules/left-pad/package.json"), "w"), indent=2)
open(os.path.join(app, "node_modules/left-pad/index.js"), "wb").write(ORIG)
sock = os.path.join(app, ".socket")
os.makedirs(sock, exist_ok=True)
before, after = git_sha256(ORIG), git_sha256(PATCHED)
json.dump({"patches": {"pkg:npm/left-pad@1.3.0": {
    "uuid": "11111111-1111-4111-8111-111111111111", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {"package/index.js": {"beforeHash": before, "afterHash": after}},
    "vulnerabilities": {}, "description": "synthetic test patch", "license": "MIT", "tier": "free"}}},
    open(os.path.join(sock, "manifest.json"), "w"), indent=2)
# what another project keeps in the shared directory
OTHER = [b"another project's blob one\n", b"another project's blob two\n"]
for b in OTHER:
    open(os.path.join(shared, git_sha256(b)), "wb").write(b)
open(os.path.join(shared, "README"), "w").write("shared blob cache\n")
blobs = os.path.join(sock, "blobs")
if kind == "linked":
    for h, b in ((before, ORIG), (after, PATCHED)):
        open(os.path.join(shared, h), "wb").write(b)
    os.symlink(os.path.relpath(shared, sock), blobs)
else:
    os.makedirs(blobs, exist_ok=True)
    open(os.path.join(blobs, before), "wb").write(ORIG)
    if kind == "entry":
        open(os.path.join(shared, after), "wb").write(PATCHED)
        os.symlink(os.path.relpath(os.path.join(shared, after), blobs), os.path.join(blobs, after))
    else:
        open(os.path.join(blobs, after), "wb").write(PATCHED)
print(before, after)
