#!/usr/bin/env python3
"""offpathmirror.py <port> <log>: an npm registry mirror whose tarballs are not on the
conventional path. Documents are the public registry's with each tarball URL re-based on
/download/ of this origin; /download/<name>/-/<file>.tgz passes the tarball through, and the
conventional /<name>/-/<file>.tgz answers 404. Logs '<path> <status>' per request."""
import sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]
UP = "https://registry.npmjs.org"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        path = self.path
        if path.endswith(".tgz") and not path.startswith("/download/"):
            status, body, ctype = 404, b'{"error":"not found"}', "application/json"
        else:
            up = path[len("/download"):] if path.startswith("/download/") else path
            try:
                req = urllib.request.Request(UP + up, headers={"Accept": self.headers.get("Accept", "*/*")})
                with urllib.request.urlopen(req, timeout=60) as r:
                    status, body, ctype = r.status, r.read(), r.headers.get("Content-Type", "application/json")
            except urllib.error.HTTPError as e:
                status, body, ctype = e.code, e.read(), "application/json"
            if "json" in ctype:
                body = body.replace(UP.encode() + b"/", b"http://127.0.0.1:%d/download/" % port)
        open(log, "a").write("%s %d\n" % (path, status))
        self.send_response(status); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
print("ready", flush=True)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
