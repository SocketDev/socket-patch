#!/usr/bin/env python3
"""revproxy.py <port> <log>: a mirror of rubygems.org on loopback. Every GET is passed to
https://rubygems.org (through the environment's proxy) and logged, one path per line."""
import sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        open(log, "a").write(self.path + "\n")
        req = urllib.request.Request("https://rubygems.org" + self.path, headers={k: v for k, v in self.headers.items() if k.lower() in ("range", "if-none-match", "accept", "user-agent")})
        try:
            r = urllib.request.urlopen(req, timeout=60); code, body, hdrs = r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            code, body, hdrs = e.code, e.read(), e.headers
        self.send_response(code)
        for k in ("Content-Type", "ETag", "Repr-Digest", "Digest", "Content-Range", "Accept-Ranges", "Last-Modified"):
            if hdrs.get(k): self.send_header(k, hdrs[k])
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_HEAD = do_GET
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
