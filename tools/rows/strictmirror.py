#!/usr/bin/env python3
"""strictmirror.py <port> <log>: an npm registry mirror that answers a path with an empty first
segment (`//left-pad/1.3.0`) with 404, as a strict mirror does, and passes every other GET on to
the public registry. Logs each request path and the status it answered."""
import sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        # The request target as sent: http.server folds a leading "//" of self.path to "/".
        raw = self.requestline.split(" ")[1] if self.requestline.count(" ") >= 2 else self.path
        self.path = raw
        if raw.startswith("//"):
            status, body, ctype = 404, b'{"error":"not found"}', "application/json"
        else:
            try:
                with urllib.request.urlopen("https://registry.npmjs.org" + self.path, timeout=60) as r:
                    status, body, ctype = r.status, r.read(), r.headers.get("Content-Type", "application/json")
            except urllib.error.HTTPError as e:
                status, body, ctype = e.code, e.read(), "application/json"
        open(log, "a").write("%s %d\n" % (self.path, status))
        self.send_response(status); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
print("ready", flush=True)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
