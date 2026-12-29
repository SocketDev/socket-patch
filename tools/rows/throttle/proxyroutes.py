#!/usr/bin/env python3
"""proxyroutes.py <port> <upstream port> <rules file> <log>
The public patch proxy's routes (/patch/batch, /patch/by-package/<purl>,
/patch/view/<uuid>, /patch/package, /patch/blob/<hash>) in front of a
stand-in that serves the org routes (../hapi.py, ../cap/hapi_agent.py), with
throttleproxy.py's rules. A /patch/<x> request is passed upstream as
/v0/orgs/o/patches/<x>; an org route is passed as it is; GET
/v0/organizations is answered here (one organization, `o`). Rules, read on
every request, one per line:
  <kind> <text> <status> <retry-after> <times> [<body>]
kind: batch | bypkg | package | view | blob | orgs | any
text: a substring of the POST body (batch, package) or of the decoded path
      (the others); `*` matches everything
status, retry-after (`-` for none, `_` for a space, `date+N`), times
      (`inf` for always): as throttleproxy.py
body: throttle (default, the proxy's error shape) | unsupported (the
      legacy proxy's `Unsupported endpoint` catch-all) | notconfigured (the
      permanent `Patch API is not configured`) | reset (no answer: the
      connection is closed with a TCP reset before any byte)
GET /__reset clears the counts. Each request is logged as
`<unix seconds> <verdict> <method> <path> [Authorization: yes|no]`."""
import sys, time, threading, urllib.request, urllib.parse, urllib.error, email.utils, socket, struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, up, rules_file, logfile = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
counts = {}; lock = threading.Lock()
BODIES = {
  "throttle": b'{"error":"Too Many Requests","message":"injected throttle"}',
  "unsupported": b'{"error":"Unsupported endpoint","message":"Endpoint POST /patch/batch is not supported."}',
  "notconfigured": b'{"error":"Service Unavailable","message":"Patch API is not configured on this server"}',
}
def rules():
    try: return [l.split() for l in open(rules_file).read().splitlines() if l.strip() and not l.startswith("#")]
    except FileNotFoundError: return []
def kind_of(method, p):
    q = p.split("?")[0]
    if method == "POST" and (q.endswith("/patches/batch") or q.endswith("/patch/batch")): return "batch"
    if method == "POST" and (q.endswith("/patches/package") or q.endswith("/patch/package")): return "package"
    if "/patches/by-package/" in q or "/patch/by-package/" in q: return "bypkg"
    if "/patches/view/" in q or "/patch/view/" in q: return "view"
    if "/patches/blob/" in q or "/patch/blob/" in q: return "blob"
    if q.endswith("/v0/organizations"): return "orgs"
    return "other"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _log(self, s):
        auth = "yes" if self.headers.get("Authorization") else "no"
        open(logfile, "a").write("%.3f %s Authorization: %s\n" % (time.time(), s, auth))
    def _rule(self, method, path, body):
        p = urllib.parse.unquote(path); k = kind_of(method, p)
        hay = body.decode(errors="replace") if k in ("batch", "package") else p
        for r in rules():
            if len(r) < 5: continue
            kind, text, status, ra, times = r[:5]
            if kind not in (k, "any"): continue
            if text != "*" and text not in hay: continue
            key = " ".join(r)
            with lock:
                n = counts.get(key, 0)
                if times != "inf" and n >= int(times): continue
                counts[key] = n + 1
            return int(status), ra, (r[5] if len(r) > 5 else "throttle")
        return None
    def _send(self, code, data, ctype="application/json", ra=None):
        self.send_response(code); self.send_header("Content-Type", ctype)
        if ra: self.send_header("Retry-After", ra)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _do(self, method):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if method == "POST" else b""
        if self.path == "/__reset":
            with lock: counts.clear()
            return self._send(200, b"")
        hit = self._rule(method, self.path, body)
        if hit:
            status, ra, bk = hit
            self._log(f"THROTTLE {status} {ra} {bk} {method} {self.path.split('?')[0]}")
            if bk == "reset":
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.connection.close(); self.close_connection = True; return
            v = None
            if ra != "-":
                v = email.utils.formatdate(time.time() + int(ra[5:]), usegmt=True) if ra.startswith("date+") else ra.replace("_", " ")
            return self._send(status, BODIES[bk], ra=v)
        self._log(f"pass {method} {self.path.split('?')[0]}")
        q = self.path
        if q.split("?")[0].endswith("/v0/organizations"):
            return self._send(200, b'{"organizations":{"1":{"id":"1","name":"o","image":null,"plan":"free","slug":"o"}}}')
        if q.startswith("/patch/"): q = "/v0/orgs/o/patches/" + q[len("/patch/"):]
        req = urllib.request.Request(f"http://127.0.0.1:{up}{q}", data=body if method == "POST" else None, method=method,
                                     headers={k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "accept-encoding")})
        try:
            with urllib.request.urlopen(req) as r: code, data, ctype = r.status, r.read(), r.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e: code, data, ctype = e.code, e.read(), e.headers.get("Content-Type", "application/json")
        self._send(code, data, ctype)
    def do_GET(self): self._do("GET")
    def do_POST(self): self._do("POST")
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
