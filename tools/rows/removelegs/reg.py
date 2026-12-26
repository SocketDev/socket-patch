#!/usr/bin/env python3
"""reg.py <port> <name>@<version>...: a stand-in npm registry that answers the version
document of each named release (tarball under registry.npmjs.org, integrity sha512-UP<version>==)
and 404s every other lookup. Logs each request path to stderr."""
import sys, json
from http.server import BaseHTTPRequestHandler, HTTPServer
served = set(sys.argv[2:])
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        parts = self.path.strip('/').split('/')
        sys.stderr.write("GET %s\n" % self.path); sys.stderr.flush()
        if len(parts) >= 2 and "%s@%s" % (parts[-2], parts[-1]) in served:
            n, v = parts[-2], parts[-1]
            body = json.dumps({"name": n, "version": v, "dist": {"tarball": "https://registry.npmjs.org/%s/-/%s-%s.tgz" % (n, n, v), "integrity": "sha512-UP%s==" % v.replace('.', '')}}).encode()
            self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
        else:
            self.send_response(404); self.send_header("content-length", "2"); self.end_headers(); self.wfile.write(b"{}")
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
