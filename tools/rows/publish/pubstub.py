#!/usr/bin/env python3
"""A registry that only takes a publish: pubstub.py <port> <out-dir>.
Every PUT body is a publish document; each attachment is written to
<out-dir>/<n>-<attachment name with / as _>. Every other request gets 404."""
import base64, json, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, out = int(sys.argv[1]), sys.argv[2]
count = [0]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self): self._send(404, {"error": "not found"})
    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        try: doc = json.loads(body)
        except Exception: return self._send(400, {"error": "bad json"})
        for name, att in (doc.get("_attachments") or {}).items():
            count[0] += 1
            os.makedirs(out, exist_ok=True)
            with open(os.path.join(out, "%d-%s" % (count[0], name.replace("/", "_"))), "wb") as f:
                f.write(base64.b64decode(att["data"]))
        self._send(201, {"ok": True})
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
