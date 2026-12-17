#!/usr/bin/env python3
"""A local release host for `socket-patch --update` and scripts/install.sh.
Serves one release (VERSION) whose linux-gnu asset holds the given file as
`socket-patch`. Paths: the updater's and install.sh's (see relrows.py)."""
import hashlib, http.server, io, tarfile, threading, time

class Release:
    def __init__(self, version, payload, asset="socket-patch-x86_64-unknown-linux-gnu.tar.gz",
                 member="socket-patch", bad_sum=False, slow=0.0):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo(member); info.size = len(payload); info.mode = 0o755
            tar.addfile(info, io.BytesIO(payload))
        self.version, self.asset, self.archive, self.slow = version, asset, buf.getvalue(), slow
        digest = hashlib.sha256(self.archive).hexdigest()
        if bad_sum: digest = "0" * 64
        self.sums = f"{digest}  {asset}\n".encode()
        self.hits = []

def serve(rel):
    R = "/SocketDev/socket-patch/releases"
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            p = self.path.split("?")[0]
            rel.hits.append((p, self.headers.get("authorization")))
            def body(data, ctype="application/octet-stream"):
                self.send_response(200); self.send_header("content-type", ctype)
                self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
            if p == f"{R}/latest":
                self.send_response(302); self.send_header("location", f"{R}/tag/v{rel.version}")
                self.send_header("content-length", "0"); self.end_headers(); return
            for prefix in (f"{R}/download/v{rel.version}/", f"{R}/latest/download/"):
                if p.startswith(prefix):
                    name = p[len(prefix):]
                    if name == "SHA256SUMS": return body(rel.sums, "text/plain")
                    if name == rel.asset:
                        if rel.slow: time.sleep(rel.slow)
                        return body(rel.archive)
            self.send_response(404); self.send_header("content-length", "0"); self.end_headers()
        def log_message(self, *a): pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}"
