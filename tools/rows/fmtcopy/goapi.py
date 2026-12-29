#!/usr/bin/env python3
"""goapi.py <port> <log> <purl> <record file key> <path of the pristine file>
A patch API for one agent-mode patch of any ecosystem: the batch, the
package's patch list, the patch view and both blobs (the pristine file and
the file with a marker line appended). GOAPI_SEED=<n> serves a newer patch
of the same release (another uuid, another marker, a later publishedAt).
  socket-patch scan --mode agent --yes --api-url http://127.0.0.1:<port> --api-token tok --org o"""
import hashlib, json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile, PURL, KEY, PRISTINE = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
SEED = int(os.environ.get("GOAPI_SEED", "0"))
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before = open(PRISTINE, "rb").read()
after = before + (b"\n// socket-patched\n" if not SEED else b"\n// socket-patched, patch %d\n" % (SEED + 1))
BLOBS = {gsha(before): before, gsha(after): after}
UUID = "4d5e6f7%d-8192-4a1b-8c2d-0123456789ac" % SEED
PUB = "2026-0%d-01T00:00:00Z" % (1 + SEED)
GHSA = "GHSA-uvbu-ildv-ex01"
VULN = {GHSA: {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _log(self, s): open(logfile, "a").write(s + "\n")
    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?")[0]); self._log(f"GET {path}")
        if "/patches/blob/" in path:
            h = path.rsplit("/", 1)[1]
            if h in BLOBS: return self._send(200, BLOBS[h], "application/octet-stream")
        if path.endswith("/patches/view/" + UUID):
            return self._send(200, json.dumps({"uuid": UUID, "purl": PURL, "publishedAt": PUB,
                "files": {KEY: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
                "vulnerabilities": VULN, "description": "x", "license": "MIT", "tier": "free"}).encode())
        if "/patches/by-package/" in path:
            tail = path.split("/patches/by-package/", 1)[1]
            hit = tail == PURL or PURL in tail
            return self._send(200, json.dumps({"patches": [{"uuid": UUID, "purl": PURL, "publishedAt": PUB,
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": VULN}] if hit else [],
                "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)); path = self.path.split("?")[0]
        self._log(f"POST {path} {body[:400].decode(errors='replace')}")
        if path.endswith("/patches/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": PURL, "patches": [{"uuid": UUID, "purl": PURL, "tier": "free", "cveIds": ["CVE-2026-7101"], "ghsaIds": [GHSA],
                   "severity": "high", "title": "fixture"}]}] if PURL in asked else []
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
