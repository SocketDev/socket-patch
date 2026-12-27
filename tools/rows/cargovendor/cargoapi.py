#!/usr/bin/env python3
"""cargoapi.py <port> <log> <purl> <uuid> <file-key> <before-file> <after-file>: a patch API that offers one patch:
batch, by-package search and view (with the after blob inline). Every request is logged."""
import base64, hashlib, json, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile, PURL, UUID, KEY = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
BB, AB = (open(p, "rb").read() for p in sys.argv[6:8])
BEFORE, AFTER = gsha(BB), gsha(AB)
VULN = {"GHSA-xxxx-yyyy-zzzz": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?")[0]); open(logfile, "a").write(f"GET {path}\n")
        if path.endswith("/patches/view/" + UUID):
            return self._send(200, json.dumps({"uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                "files": {KEY: {"beforeHash": BEFORE, "afterHash": AFTER, "blobContent": base64.b64encode(AB).decode(), "beforeBlobContent": base64.b64encode(BB).decode()}},
                "vulnerabilities": VULN, "description": "x", "license": "MIT", "tier": "free"}).encode())
        if "/patches/by-package/" in path and path.endswith(PURL):
            return self._send(200, json.dumps({"patches": [{"uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": VULN}], "canAccessPaidPatches": False}).encode())
        for h, b in ((BEFORE, BB), (AFTER, AB)):
            if path.endswith("/" + h): return self._send(200, b, "application/octet-stream")
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        open(logfile, "a").write(f"POST {self.path.split('?')[0]} {body[:200]!r}\n")
        if self.path.split("?")[0].endswith("/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": PURL, "patches": [{"uuid": UUID, "purl": PURL, "tier": "free", "cveIds": ["CVE-2026-0001"], "ghsaIds": ["GHSA-xxxx-yyyy-zzzz"],
                   "severity": "high", "title": "t", "publishedAt": "2026-01-01T00:00:00Z"}]}] if PURL in asked else []
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
