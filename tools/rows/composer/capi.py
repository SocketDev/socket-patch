#!/usr/bin/env python3
"""A stand-in patch service for one Composer package (lock edits only: the
zip is never fetched by these rows).

usage: capi.py <port> <vendor/name@version>
Env: CAPI_SEED=<n> another patch (uuid) of the release;
CAPI_WITHDRAWN=<seed> that seed's uuid answers `withdrawn`;
CAPI_NONE=1 no patch on offer; CAPI_LOG=<file> appends each request line
(did Composer ask for the patched archive?); CAPI_FILE=<key> the file the
record names (default src/Monolog/Logger.php; give one the package holds
to get `hash_mismatch` from `vex` instead of `file_not_found`).
"""
import hashlib, json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, spec = int(sys.argv[1]), sys.argv[2]
name, version = spec.rsplit("@", 1)
origin = f"http://127.0.0.1:{port}"
purl = f"pkg:composer/{name}@{version}"
def uid(text):
    h = hashlib.sha256(text.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"
def patch(seed):
    uuid = uid(f"patch:{spec}:{seed}"); token = uid(f"grant:{uuid}")
    url = f"{origin}/patch/composer/{name}/{version}/{token}/{uuid}/{name.split('/')[-1]}-{version}.zip"
    return uuid, {"status": "granted", "url": url, "purl": purl, "registryOverride": None,
                  "artifacts": [{"kind": "tarball", "url": url,
                                 "integrity": {"sha1": hashlib.sha1(uuid.encode()).hexdigest()}}]}
seed = os.environ.get("CAPI_SEED", "0")
uuid, ref = patch(seed)
REFS = {uuid: ref}
if os.environ.get("CAPI_WITHDRAWN") is not None:
    REFS[patch(os.environ["CAPI_WITHDRAWN"])[0]] = {"status": "withdrawn"}
offered = not os.environ.get("CAPI_NONE")
if not offered:
    REFS[uuid] = {"status": "withdrawn"}
published = "2025-06-01T00:00:00Z" if seed == "0" else "2026-06-01T00:00:00Z"
batch = {"uuid": uuid, "purl": purl, "tier": "free", "cveIds": ["CVE-2024-0001"], "ghsaIds": ["GHSA-aaaa-bbbb-cccc"],
         "severity": "high", "title": "stand-in", "publishedAt": published}
vuln = {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2024-0001"], "summary": "stand-in", "severity": "high", "description": "stand-in"}}
record = {"uuid": uuid, "purl": purl, "publishedAt": published, "description": "stand-in", "license": "MIT",
          "tier": "free", "vulnerabilities": vuln}
view = dict(record, files={os.environ.get("CAPI_FILE", "src/Monolog/Logger.php"): {"beforeHash": "a" * 64, "afterHash": "b" * 64}})
print(purl, uuid, "offered" if offered else "withdrawn", flush=True)
def norm(p): return urllib.parse.unquote(p).split("?")[0]
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        if os.environ.get("CAPI_LOG"):
            open(os.environ["CAPI_LOG"], "a").write(f"{self.command} {self.path}\n")
    def send(self, status, body):
        body = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def any(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?")[0]
        rest = path.split("/patches/", 1)[1] if "/patches/" in path else (path[7:] if path.startswith("/patch/") else None)
        if method == "GET" and path == "/v0/organizations":
            return self.send(200, {"organizations": {"o": {"id": "o", "name": None, "image": None, "plan": "enterprise", "slug": "acme"}}})
        if method == "POST" and rest == "batch":
            pk = [{"purl": c["purl"], "patches": [batch]} for c in json.loads(body)["components"]
                  if offered and norm(c["purl"]).lower() == purl.lower()]
            return self.send(200, {"packages": pk, "canAccessPaidPatches": True})
        if method == "POST" and rest == "package":
            return self.send(200, {"results": {u: REFS.get(u, {"status": "not_found"}) for u in json.loads(body)["uuids"]}})
        if method == "GET" and rest and rest.startswith("view/"):
            return self.send(200, view) if offered and rest[5:] == uuid else self.send(404, {"error": "not found"})
        if method == "GET" and rest and rest.startswith("by-package/"):
            hit = offered and norm(rest[11:]).lower() == purl.lower()
            return self.send(200, {"patches": [record] if hit else [], "canAccessPaidPatches": True})
        self.send(404, {"error": "not served"})
    def do_GET(self): self.any("GET")
    def do_POST(self): self.any("POST")
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
