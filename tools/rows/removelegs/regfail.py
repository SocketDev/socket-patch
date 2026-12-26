#!/usr/bin/env python3
"""regfail.py <port> <status> <name>@<version>...: the public npm registry's version
documents, forwarded as they are, except that each named release answers <status>
(503: an outage between two lookups; 404: a release that was unpublished).
For the upstream restore of a hosted npm pin: SOCKET_NPM_REGISTRY=http://127.0.0.1:<port>."""
import sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
status = int(sys.argv[2]); failing = set(sys.argv[3:])
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        parts = self.path.strip('/').split('/')
        rel = "%s@%s" % ('/'.join(parts[:-1]), parts[-1])
        sys.stderr.write("GET %s%s\n" % (self.path, " -> %d" % status if rel in failing else "")); sys.stderr.flush()
        if rel in failing:
            self.send_response(status); self.send_header("content-length", "0"); self.end_headers(); return
        try:
            with urllib.request.urlopen("https://registry.npmjs.org" + self.path, timeout=30) as r:
                body = r.read(); code = r.status
        except urllib.error.HTTPError as e:
            body = e.read(); code = e.code
        self.send_response(code); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
