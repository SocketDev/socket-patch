#!/usr/bin/env python3
"""A patch API that knows no patch and one token. Every request is logged
with the Authorization header it carried. The org routes answer 401 without
`Bearer <TOKEN>`; the proxy routes (/patch/...) answer without a token.
usage: tokapi.py <port> <log> <token>"""
import sys, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile, TOKEN = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data):
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _auth(self):
        a = self.headers.get("Authorization")
        return a, (a is not None and a.strip() == "Bearer " + TOKEN)
    def _log(self, method, ok, a, body=b""):
        shown = "none" if a is None else ("the token" if ok else "another value: %r" % a.replace(TOKEN, "<TOKEN>"))
        open(logfile, "a").write(f"{method} {self.path.split('?')[0]}  Authorization: {shown}\n")
    def do_GET(self):
        a, ok = self._auth(); self._log("GET", ok, a)
        p = self.path.split("?")[0]
        if p.startswith("/patch/"): return self._send(404, b'{"error":"not found"}')
        if not ok: return self._send(401, b'{"error":{"message":"Unauthorized"}}')
        if p == "/v0/organizations":
            return self._send(200, json.dumps({"organizations": {"1": {"id": "1", "name": "Acme", "slug": "acme", "plan": "enterprise", "image": None}}}).encode())
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        a, ok = self._auth(); self._log("POST", ok, a, body)
        p = self.path.split("?")[0]
        if p.startswith("/patch/"):
            if p.endswith("/batch"): return self._send(200, b'{"packages":[],"canAccessPaidPatches":false}')
            return self._send(404, b'{"error":"not found"}')
        if not ok: return self._send(401, b'{"error":{"message":"Unauthorized"}}')
        if p.endswith("/batch"): return self._send(200, b'{"packages":[],"canAccessPaidPatches":true}')
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
