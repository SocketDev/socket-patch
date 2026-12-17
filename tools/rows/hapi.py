#!/usr/bin/env python3
"""A hosted patch server for real npm packages, on one loopback origin:
the Socket API (batch, by-package, package, view), each patched tarball at
its granted URL and the patch's own registry document beside it. Enough for
`scan --mode hosted` (trustLockfile and the registry route), `scan --mode
vendored`, `vex`, `rollback` and `vendor --revert` on a project locked by
a real npm-family tool.
usage: hapi.py <port> <log> <name>@<version>[=<file-in-package>] ...
  socket-patch <command> --api-url http://127.0.0.1:<port> --api-token tok
      --org o --patch-server-url http://127.0.0.1:<port>
The patched tarball is the registry's (`npm pack`) with a marker line
prepended to the named file (default index.js). HAPI_SEED=<n> serves another
patch (uuid, bytes, a later publishedAt) for the same releases: restart with
it for a newer patch. A fresh checkout of a project is its files without
node_modules and .git."""
import base64, gzip, hashlib, io, json, subprocess, sys, tarfile, tempfile, os, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile = int(sys.argv[1]), sys.argv[2]
ORIGIN = f"http://127.0.0.1:{port}"
TOKEN = "22222222-2222-4222-8222-222222222222"
SEED = int(os.environ.get("HAPI_SEED", "0"))
MARKER = b"/* socket-patched */\n" if not SEED else b"/* socket-patched %d */\n" % SEED
def git_sha256(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
P = {}
for i, arg in enumerate(sys.argv[3:]):
    spec, _, member = arg.partition("=")
    member = member or "index.js"
    name, _, version = spec.rpartition("@")
    uuid = "%08x-1111-4111-8111-%012x" % (0xa0000000 + i + 0x100000 * SEED, i)
    d = tempfile.mkdtemp()
    out = subprocess.run(["npm", "pack", spec, "--silent", "--pack-destination", d], capture_output=True, text=True)
    tgz = os.path.join(d, os.listdir(d)[0])
    src = tarfile.open(tgz, "r:gz")
    buf = io.BytesIO(); manifest = None; before = after = None
    with tarfile.open(fileobj=buf, mode="w:gz") as dst:
        for m in src.getmembers():
            data = src.extractfile(m).read() if m.isfile() else None
            if m.name == "package/package.json": manifest = json.loads(data)
            if m.name == "package/" + member:
                before = git_sha256(data); data = MARKER + data; after = git_sha256(data); m.size = len(data)
            dst.addfile(m, io.BytesIO(data) if data is not None else None)
    assert before, f"{member} not in {spec}"
    patched = buf.getvalue()
    sri = "sha512-" + base64.b64encode(hashlib.sha512(patched).digest()).decode()
    reg = f"/patch/npm/{name}/{version}/{TOKEN}/{uuid}/"
    base = name.rsplit("/", 1)[-1]
    P[uuid] = dict(name=name, version=version, purl=f"pkg:npm/{name}@{version}", uuid=uuid, tgz=patched, sri=sri,
                   reg=reg, tarball=f"{reg}{base}-{version}.tgz", manifest=manifest, member=member, before=before, after=after)
    print(uuid, spec, sri[:24], flush=True)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _log(self, s): open(logfile, "a").write(s + "\n")
    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?")[0])
        self._log(f"GET {path}")
        for p in P.values():
            if path == p["tarball"]: return self._send(200, p["tgz"], "application/octet-stream")
            if path == p["reg"] + p["name"]:
                doc = dict(p["manifest"]); doc["dist"] = {"tarball": ORIGIN + p["tarball"], "integrity": p["sri"]}
                return self._send(200, json.dumps({"name": p["name"], "dist-tags": {"latest": p["version"]},
                                                   "versions": {p["version"]: doc}}).encode())
            if path.endswith("/patches/view/" + p["uuid"]):
                return self._send(200, json.dumps({"uuid": p["uuid"], "purl": p["purl"], "publishedAt": "2026-0%d-01T00:00:00Z" % (1 + SEED),
                    "files": {"package/" + p["member"]: {"beforeHash": p["before"], "afterHash": p["after"]}},
                    "vulnerabilities": {"GHSA-xxxx-yyyy-zzzz": {"cves": [], "summary": "s", "severity": "high", "description": "d"}},
                    "description": "x", "license": "MIT", "tier": "free"}).encode())
        if "/patches/by-package/" in path:
            tail = path.split("/patches/by-package/", 1)[1]
            hits = [p for p in P.values() if p["purl"] == tail or p["purl"] in tail]
            return self._send(200, json.dumps({"patches": [{"uuid": p["uuid"], "purl": p["purl"], "publishedAt": "2026-0%d-01T00:00:00Z" % (1 + SEED),
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}} for p in hits],
                "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        self._log(f"POST {path} {body[:300].decode(errors='replace')}")
        if path.endswith("/patches/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": p["purl"], "patches": [{"uuid": p["uuid"], "purl": p["purl"], "tier": "free", "cveIds": [], "ghsaIds": [],
                   "severity": "high", "title": "fixture"}]} for p in P.values() if p["purl"] in asked]
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        if path.endswith("/patches/package"):
            res = {p["uuid"]: {"status": "granted", "url": ORIGIN + p["tarball"], "purl": p["purl"],
                   "artifacts": [{"kind": "tarball", "url": ORIGIN + p["tarball"], "integrity": {"sha512": p["sri"]}}],
                   "registryOverride": None, "npmRegistryUrl": ORIGIN + p["reg"]} for p in P.values()}
            return self._send(200, json.dumps({"results": res}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
