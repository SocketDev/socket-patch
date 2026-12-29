#!/usr/bin/env python3
"""Log every request line to a file; answer 404."""
import sys, http.server
log = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        n = int(self.headers.get("content-length") or 0)
        self.rfile.read(n)
        with open(log, "a") as f:
            f.write(f"{self.command} {self.path}\n")
        self.send_response(404); self.send_header("content-length", "0"); self.end_headers()
    do_GET = do_POST = do_HEAD = do_PUT = _any
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
