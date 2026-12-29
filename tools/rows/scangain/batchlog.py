#!/usr/bin/env python3
"""A patch API that knows no patch (../emptyapi.py) and logs every PURL a batch asks about.
usage: batchlog.py <port> <log file>"""
import json, re, sys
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
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        purls = sorted(set(re.findall(r'pkg:[^"\\]+', body)))
        open(logfile, "a").write(f"POST {self.path} {len(purls)} purls: {' '.join(purls)}\n")
        if self.path.split("?")[0].endswith("/batch"):
            return self._send(200, b'{"packages":[],"canAccessPaidPatches":false}')
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
