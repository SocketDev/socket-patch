#!/usr/bin/env python3
"""failproxy.py <port> <upstream port> <rules file> <log>
A loopback proxy in front of a stand-in patch API (hapi.py, hapi_agent.py)
that fails chosen lookups, so a capped scan can be run over incomplete data.
The rules file is read on every request, one rule per line:
  batch <text>     POST .../patches/batch whose body holds <text>: 500
  bypkg <text>     GET  .../patches/by-package/<...> whose path holds <text>: 500
  package [text]   POST .../patches/package (the hosted reference lookup), any or one whose body holds <text>: 500
  view <text>      GET  .../patches/view/<...> whose path holds <text>: 500
Every request is logged as `<verdict> <method> <path>`. Point --api-url at
this port and --patch-server-url at the upstream's."""
import sys, urllib.request, urllib.parse, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, up, rules_file, logfile = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
def rules():
    try: return [l.split(None, 1) for l in open(rules_file).read().splitlines() if l.strip() and not l.startswith("#")]
    except FileNotFoundError: return []
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _fail(self, method, path, body):
        p = urllib.parse.unquote(path)
        for r in rules():
            kind, text = r[0], (r[1] if len(r) > 1 else "")
            if kind == "batch" and method == "POST" and p.split("?")[0].endswith("/patches/batch") and text in body.decode(errors="replace"): return True
            if kind == "bypkg" and method == "GET" and "/patches/by-package/" in p and text in p: return True
            if kind == "package" and method == "POST" and p.split("?")[0].endswith("/patches/package") and text in body.decode(errors="replace"): return True
            if kind == "view" and method == "GET" and "/patches/view/" in p and text in p: return True
        return False
    def _do(self, method):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if method == "POST" else b""
        if self._fail(method, self.path, body):
            open(logfile, "a").write(f"FAIL {method} {self.path} {body[:120].decode(errors='replace')}\n")
            data = b'{"error":"injected failure"}'
            self.send_response(500); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
        open(logfile, "a").write(f"pass {method} {self.path} {body[:120].decode(errors='replace')}\n")
        req = urllib.request.Request(f"http://127.0.0.1:{up}{self.path}", data=body if method == "POST" else None, method=method,
                                     headers={k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "accept-encoding")})
        try:
            with urllib.request.urlopen(req) as r: code, data, ctype = r.status, r.read(), r.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e: code, data, ctype = e.code, e.read(), e.headers.get("Content-Type", "application/json")
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self): self._do("GET")
    def do_POST(self): self._do("POST")
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
