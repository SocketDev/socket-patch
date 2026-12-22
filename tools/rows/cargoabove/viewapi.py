#!/usr/bin/env python3
"""viewapi.py <port> <log> <purl> <uuid> <file-key> <before-file> <after-file>: a patch API that knows one patch
by its UUID (`/patches/view/<uuid>`), for `vex` over a lockfile-wired pin with no local record. Every request is
logged. Point `--api-url` at it with `--api-token tok --org o`."""
import hashlib, json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile, PURL, UUID, KEY = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
BEFORE, AFTER = (gsha(open(p, "rb").read()) for p in sys.argv[6:8])
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data):
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        path = self.path.split("?")[0]; open(logfile, "a").write(f"GET {path}\n")
        if path.endswith("/patches/view/" + UUID):
            return self._send(200, json.dumps({"uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
                "files": {KEY: {"beforeHash": BEFORE, "afterHash": AFTER}},
                "vulnerabilities": {"GHSA-xxxx-yyyy-zzzz": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
                "description": "x", "license": "MIT", "tier": "free"}).encode())
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        open(logfile, "a").write(f"POST {self.path.split('?')[0]} {body[:200]!r}\n"); self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
