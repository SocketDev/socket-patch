#!/usr/bin/env python3
"""A patch API that holds one patch, keyed as the registry publishes the
release: pkg:pypi/six@1.16.0. Exact purl matching, every request logged."""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile = int(sys.argv[1]), sys.argv[2]
PURL, UUID = "pkg:pypi/six@1.16.0", "44444444-4444-4444-8444-444444444444"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data):
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        open(logfile, "a").write(f"GET {self.path}\n"); self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        open(logfile, "a").write(f"POST {self.path} {body[:400]!r}\n")
        if self.path.split("?")[0].endswith("/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": PURL, "patches": [{"uuid": UUID, "purl": PURL, "tier": "free", "cveIds": [], "ghsaIds": [],
                   "severity": "high", "title": "pep440 fixture"}]}] if PURL in asked else []
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
