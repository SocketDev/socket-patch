#!/usr/bin/env python3
"""badreg.py: three stand-in registries on loopback for a restore that goes wrong.
18561 answers 401 to everything, 18562 answers 200 with `{}`, 18563 answers 200 with bytes
that are not UTF-8. Each request line is appended to <log> (the Authorization header's presence too)."""
import sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log = sys.argv[1]
def make(kind):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            with open(log, "a") as f: f.write("%s %s auth=%s\n" % (kind, self.path, "yes" if self.headers.get("Authorization") else "no"))
            if kind == "401":
                self.send_response(401); self.send_header("Content-Length", "0"); self.end_headers(); return
            body = b"{}" if kind == "empty" else b"\xff\xfe\x00not text\xff"
            self.send_response(200); self.send_header("Content-Type", "application/json" if kind == "empty" else "application/octet-stream")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        do_HEAD = do_GET
        def log_message(self, *a): pass
    return H
for port, kind in ((18561, "401"), (18562, "empty"), (18563, "binary")):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), make(kind)).serve_forever, daemon=True).start()
threading.Event().wait()
