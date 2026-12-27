#!/usr/bin/env python3
"""sink.py <port> <log>: answer every request 404 and log its method, path and
User-Agent, one line each."""
import sys, http.server
port, log = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _do(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        with open(log, "a") as f: f.write(f"{self.command} {self.path} ua={self.headers.get('User-Agent','-')}\n")
        self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_POST = do_HEAD = do_PUT = _do
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
