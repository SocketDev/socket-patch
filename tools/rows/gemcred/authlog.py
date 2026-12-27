#!/usr/bin/env python3
"""authlog.py <port> <log>: serve the current directory, logging each
request line with its Authorization header (decoded when Basic)."""
import sys, base64, http.server, functools
port, log = int(sys.argv[1]), sys.argv[2]
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def _note(self):
        a = self.headers.get("Authorization", "-")
        if a.startswith("Basic "):
            try: a = "Basic " + base64.b64decode(a[6:]).decode()
            except Exception: pass
        with open(log, "a") as f: f.write(f"{self.command} {self.path} auth={a} ua={self.headers.get('User-Agent','-')[:40]}\n")
    def do_GET(self): self._note(); super().do_GET()
    def do_HEAD(self): self._note(); super().do_HEAD()
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
