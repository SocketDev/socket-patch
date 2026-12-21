#!/usr/bin/env python3
"""countapi.py <port> <log>: a patch API with no patch that logs, per batch request, how many purls of each ecosystem it was asked for."""
import sys, json, collections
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
        c = collections.Counter()
        try:
            def walk(v):
                if isinstance(v, str) and v.startswith("pkg:"): c[v.split("/")[0]] += 1
                elif isinstance(v, list): [walk(x) for x in v]
                elif isinstance(v, dict): [walk(x) for x in v.values()]
            walk(json.loads(body))
        except Exception as e: c["unparsed"] += 1
        open(logfile, "a").write(f"POST {self.path} {json.dumps(c, sort_keys=True)}\n")
        if self.path.split("?")[0].endswith("/batch"):
            return self._send(200, b'{"packages":[],"canAccessPaidPatches":false}')
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
