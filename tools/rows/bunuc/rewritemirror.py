#!/usr/bin/env python3
"""rewritemirror.py <port> <log>: an npm registry mirror that serves the public registry's
documents with every tarball URL re-based on itself (as Verdaccio, Artifactory and Nexus do) and
passes tarballs through. Logs '<path> <status> auth=<yes|no>' per request."""
import sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]
UP = "https://registry.npmjs.org"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        try:
            req = urllib.request.Request(UP + self.path, headers={"Accept": self.headers.get("Accept", "*/*")})
            with urllib.request.urlopen(req, timeout=60) as r:
                status, body, ctype = r.status, r.read(), r.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e:
            status, body, ctype = e.code, e.read(), "application/json"
        if "json" in ctype:
            body = body.replace(UP.encode() + b"/", b"http://127.0.0.1:%d/" % port)
        open(log, "a").write("%s %d auth=%s\n" % (self.path, status, "yes" if self.headers.get("Authorization") else "no"))
        self.send_response(status); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
print("ready", flush=True)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
