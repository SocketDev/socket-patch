#!/usr/bin/env python3
"""A patch API that knows no patch; logs every purl a batch asks about, whole bodies
(../emptyapi.py keeps 400 bytes of a body, too few past about ten packages)."""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile = int(sys.argv[1]), sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data):
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.split("?")[0].endswith("/batch"):
            try:
                with open(logfile, "a") as f:
                    for c in json.loads(body).get("components", []): f.write(str(c.get("purl")) + "\n")
            except Exception:
                open(logfile, "a").write("UNPARSED\n")
            return self._send(200, b'{"packages":[],"canAccessPaidPatches":false}')
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
