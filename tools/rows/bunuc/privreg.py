#!/usr/bin/env python3
"""privreg.py <port> <log> [squat]: two npm registries on one loopback origin.
  /reg/    a private registry holding @acme-rows/pkg@1.0.0. Every request needs
           `Authorization: Bearer s3cret` and gets 401 without it.
  /npmjs/  a stand-in for the public registry (point SOCKET_NPM_REGISTRY at it). It answers
           404 for the package, or, started with `squat`, serves another package of the same
           name and version (other bytes, so another integrity).
Logs '<path> <status> auth=<yes|no>' per request."""
import base64, hashlib, io, json, sys, tarfile, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]; squat = "squat" in sys.argv[3:]
ORIGIN = f"http://127.0.0.1:{port}"; NAME, VERSION = "@acme-rows/pkg", "1.0.0"
def tgz(marker):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in (("package/package.json", json.dumps({"name": NAME, "version": VERSION, "main": "index.js"}) + "\n"),
                           ("package/index.js", f"module.exports = {marker!r};\n")):
            data = text.encode(); info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o644
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()
def registry(prefix, body):
    dist = {"tarball": f"{ORIGIN}{prefix}{NAME}/-/pkg-{VERSION}.tgz", "shasum": hashlib.sha1(body).hexdigest(),
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(body).digest()).decode()}
    version = {"name": NAME, "version": VERSION, "main": "index.js", "dist": dist}
    return {f"{prefix}{NAME}": json.dumps({"name": NAME, "dist-tags": {"latest": VERSION}, "versions": {VERSION: version}}).encode(),
            f"{prefix}{NAME}/{VERSION}": json.dumps(version).encode(), f"{prefix}{NAME}/-/pkg-{VERSION}.tgz": body}
PRIVATE = registry("/reg/", tgz("private"))
PUBLIC = registry("/npmjs/", tgz("public squat")) if squat else {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?")[0]); auth = self.headers.get("Authorization")
        if path.startswith("/reg/") and auth != "Bearer s3cret": status, body = 401, b'{"error":"unauthorized"}'
        elif path in PRIVATE: status, body = 200, PRIVATE[path]
        elif path in PUBLIC: status, body = 200, PUBLIC[path]
        else: status, body = 404, b'{"error":"not found"}'
        open(log, "a").write("%s %d auth=%s\n" % (path, status, "yes" if auth else "no"))
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream" if path.endswith(".tgz") else "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
print("ready", flush=True)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
