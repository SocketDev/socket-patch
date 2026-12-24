#!/usr/bin/env python3
"""A patch API whose every offer is a paid-tier patch, for an org that cannot
access paid patches: paidapi.py <port> <log>. Every purl a batch asks about
gets one paid patch; every other request answers 404 and is logged."""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile = int(sys.argv[1]), sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data):
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        open(logfile, "a").write(f"GET {self.path}\n"); self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        open(logfile, "a").write(f"POST {self.path} {body[:300]!r}\n")
        if self.path.split("?")[0].endswith("/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": p, "patches": [{"uuid": "cccccccc-cccc-4ccc-8ccc-%012x" % i, "purl": p, "tier": "paid",
                   "cveIds": [], "ghsaIds": [], "severity": "high", "title": "fixture"}]} for i, p in enumerate(asked)]
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
