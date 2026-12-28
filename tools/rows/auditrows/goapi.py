#!/usr/bin/env python3
"""goapi.py <port> <module> <version> <uuid> <socket version> <zip h1> <go.mod h1> <record json>
A stand-in for the patch API for one hosted Go patch: `view/<uuid>` answers the record, and
`patches/package` answers a grant whose goproxy override names patch.socket.dev/gopatch/<uuid>.
Go fetches that module through GOPROXY (a file proxy), never from here."""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port, mod, ver, uuid, sver, zip_h1, mod_h1, record = sys.argv[1:9]
rec = json.load(open(record)); smod = "patch.socket.dev/gopatch/" + uuid
url = "https://patch.socket.dev/%s/@v/%s.zip" % (smod, sver)
grant = {"results": {uuid: {"status": "granted", "url": url, "purl": rec["purl"],
    "artifacts": [{"kind": "tarball", "url": url, "integrity": {}}],
    "registryOverride": {"kind": "goproxy", "indexUrl": "https://patch.socket.dev", "identifiers": {
        "name": mod, "version": ver, "goModulePath": smod, "goModuleVersion": sver,
        "goZipDirhashH1": zip_h1, "goModH1": mod_h1}}}}}
class H(BaseHTTPRequestHandler):
    def _send(self, code, body):
        b = json.dumps(body).encode(); self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        sys.stderr.write("GET %s\n" % self.path)
        if self.path.split("?")[0].endswith("/patches/view/" + uuid): return self._send(200, rec)
        self._send(404, {"error": "not found"})
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n)
        sys.stderr.write("POST %s %s\n" % (self.path, body[:300].decode("utf8", "replace")))
        if self.path.split("?")[0].endswith("/patches/package"): return self._send(200, grant)
        self._send(404, {"error": "not found"})
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", int(port)), H).serve_forever()
