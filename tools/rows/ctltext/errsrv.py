#!/usr/bin/env python3
"""A host that answers every request with one status and a hostile body.
usage: errsrv.py <port> <status> <json|text>"""
import sys, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, status, shape = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
H = "TITLE\x1b]0;PWNED\x07 CLR\x1b[2J\x1b[H C1\u009b2J BS\x08\x08 END"
body = (json.dumps({"error": {"message": "boom " + H}}) if shape == "json" else "boom " + H).encode()
class S(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _a(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        self.send_response(status); self.send_header("Content-Type", "application/json" if shape == "json" else "text/plain")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = _a
ThreadingHTTPServer(("127.0.0.1", port), S).serve_forever()
