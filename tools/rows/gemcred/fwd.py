#!/usr/bin/env python3
"""fwd.py <port> <upstream-url> <log>: forward every request to <upstream>
and log its method, path, headers and body (the body truncated at 4 kB)."""
import sys, http.server, urllib.request, urllib.error
port, up, log = int(sys.argv[1]), sys.argv[2].rstrip("/"), sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _do(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        with open(log, "a") as f:
            f.write(f"{self.command} {self.path}\n")
            for k, v in self.headers.items(): f.write(f"  {k}: {v}\n")
            if body: f.write("  BODY " + body[:4096].decode("utf-8", "replace") + "\n")
        req = urllib.request.Request(up + self.path, data=body or None, method=self.command)
        for k, v in self.headers.items():
            if k.lower() not in ("host", "content-length", "accept-encoding", "connection"): req.add_header(k, v)
        try:
            r = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=60); code, hdrs, data = r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            code, hdrs, data = e.code, e.headers, e.read()
        self.send_response(code)
        for k, v in hdrs.items():
            if k.lower() not in ("transfer-encoding", "content-length", "connection"): self.send_header(k, v)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _do
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
