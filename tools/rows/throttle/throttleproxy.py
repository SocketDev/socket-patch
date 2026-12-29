#!/usr/bin/env python3
"""throttleproxy.py <port> <upstream port> <rules file> <log>
A loopback proxy in front of a stand-in patch API (../hapi.py,
../cap/hapi_agent.py) that throttles chosen requests, so a command can be
run against a patch service that answers 429 / 503. The rules file is read
on every request, one rule per line:
  <kind> <text> <status> <retry-after> <times>
kind: batch | bypkg | package | view | blob | orgs | any
text: a substring of the POST body (batch, package) or of the decoded path
      (the others); `*` matches everything
status: the HTTP status to answer (429, 503, 500, ...)
retry-after: the Retry-After header's value with `_` for a space, or `-`
      for none (`date+N` writes an HTTP-date N seconds from now)
times: how many matching requests get that answer before the rule lets
      them through; `inf` for always
A rule's count lives as long as the proxy and the rule's line: `reset` as a
request path (GET /__reset) clears every count. Every request is logged as
`<unix seconds, 3 decimals> <verdict> <method> <path>`. Point --api-url at
this port and --patch-server-url at the upstream's."""
import sys, time, threading, urllib.request, urllib.parse, urllib.error, email.utils
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, up, rules_file, logfile = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
counts = {}; lock = threading.Lock()
def rules():
    try: return [l.split() for l in open(rules_file).read().splitlines() if l.strip() and not l.startswith("#")]
    except FileNotFoundError: return []
def kind_of(method, p):
    q = p.split("?")[0]
    if method == "POST" and q.endswith("/patches/batch"): return "batch"
    if method == "POST" and q.endswith("/patches/package"): return "package"
    if "/patches/by-package/" in q: return "bypkg"
    if "/patches/view/" in q: return "view"
    if "/patches/blob/" in q or "/patch/blob/" in q: return "blob"
    if q.endswith("/v0/organizations"): return "orgs"
    return "other"
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _log(self, s): open(logfile, "a").write("%.3f %s\n" % (time.time(), s))
    def _rule(self, method, path, body):
        p = urllib.parse.unquote(path); k = kind_of(method, p)
        hay = body.decode(errors="replace") if k in ("batch", "package") else p
        for r in rules():
            if len(r) < 5: continue
            kind, text, status, ra, times = r[:5]
            if kind not in (k, "any"): continue
            if text != "*" and text not in hay: continue
            key = " ".join(r[:5])
            with lock:
                n = counts.get(key, 0)
                if times != "inf" and n >= int(times): continue
                counts[key] = n + 1
            return int(status), ra
        return None
    def _do(self, method):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if method == "POST" else b""
        if self.path == "/__reset":
            with lock: counts.clear()
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers(); return
        hit = self._rule(method, self.path, body)
        if hit:
            status, ra = hit
            self._log(f"THROTTLE {status} {ra} {method} {self.path} {body[:100].decode(errors='replace')}")
            data = b'{"error":{"message":"injected throttle"}}'
            self.send_response(status); self.send_header("Content-Type", "application/json")
            if ra != "-":
                v = email.utils.formatdate(time.time() + int(ra[5:]), usegmt=True) if ra.startswith("date+") else ra.replace("_", " ")
                self.send_header("Retry-After", v)
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
        self._log(f"pass {method} {self.path} {body[:100].decode(errors='replace')}")
        req = urllib.request.Request(f"http://127.0.0.1:{up}{self.path}", data=body if method == "POST" else None, method=method,
                                     headers={k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "accept-encoding")})
        try:
            with urllib.request.urlopen(req) as r: code, data, ctype = r.status, r.read(), r.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e: code, data, ctype = e.code, e.read(), e.headers.get("Content-Type", "application/json")
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self): self._do("GET")
    def do_POST(self): self._do("POST")
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
