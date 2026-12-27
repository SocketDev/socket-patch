#!/usr/bin/env python3
"""front.py <front-port> <store-port> <upstream-url> <log> [prefix ...]
A patch service that hands its downloads to another origin, as a service in
front of object storage or a CDN does. Two servers in one process:
- the front forwards every request to <upstream> (a stand-in patch API such
  as ../pypi/pyapi.py or ../hapi.py) and rewrites the upstream's origin in
  JSON answers to its own, so granted URLs name the front. A GET whose path
  starts with one of the prefixes (default: /patch/) is answered with
  `302 Location: http://127.0.0.1:<store-port>/store/<key>/<leaf>`;
- the store serves the bytes for <key> (fetched from the upstream path the
  front remembered) and logs every header of the request.
The store URL holds nothing of the front's URL, so whatever the store's log
shows of it came in a header. FRONT_STATUS picks the redirect's status
(302). FRONT_HOST names the store in the Location (127.0.0.1; `localhost`
gives another host name on the same machine). FRONT_STRIP=<prefix> drops
a leading path prefix before a request is forwarded (a registry that takes
its token as a path segment); FRONT_PROXY=1 reaches the upstream through
the environment's proxy (a public registry as the upstream).
FRONT_LOCATION=<url> is the Location of every redirect, verbatim (a signed
URL on a port nothing listens on, to read the error that quotes it).
FRONT_TAMPER=1 redirects nothing: a GET under a prefix is answered with the
upstream's bytes and one byte more (a service whose download is not the
bytes its grant states). FRONT_TLS=<dir> serves both origins over https
with <dir>/leaf.pem and <dir>/leaf.key (the repository's
crates/socket-patch-core/tests/tls-ca; give the CLI SSL_CERT_FILE=<dir>/ca.pem)."""
import sys, os, http.server, urllib.request, urllib.error, threading, secrets, ssl
fport, sport, up, log = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3].rstrip("/"), sys.argv[4]
prefixes = sys.argv[5:] or ["/patch/"]
STATUS = int(os.environ.get("FRONT_STATUS", "302")); SHOST = os.environ.get("FRONT_HOST", "127.0.0.1")
TLS = os.environ.get("FRONT_TLS"); SCHEME = "https" if TLS else "http"
ME = f"{SCHEME}://127.0.0.1:{fport}"; keys = {}; lock = threading.Lock()
STRIP = os.environ.get("FRONT_STRIP", ""); OPENER = urllib.request.build_opener() if os.environ.get("FRONT_PROXY") == "1" else urllib.request.build_opener(urllib.request.ProxyHandler({}))
def note(who, h):
    with lock, open(log, "a") as f:
        f.write(f"{who} {h.command} {h.path}\n")
        for k, v in h.headers.items(): f.write(f"  {k}: {v}\n")
def fetch(method, path, headers, body):
    if STRIP and path.startswith(STRIP): path = path[len(STRIP):]
    req = urllib.request.Request(up + path, data=body or None, method=method)
    for k, v in headers.items():
        if k.lower() not in ("host", "content-length", "accept-encoding", "connection", "referer"): req.add_header(k, v)
    try:
        r = OPENER.open(req, timeout=60); return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
def answer(h, code, hdrs, data):
    h.send_response(code)
    for k, v in hdrs.items():
        if k.lower() not in ("transfer-encoding", "content-length", "connection"): h.send_header(k, v)
    h.send_header("Content-Length", str(len(data))); h.end_headers()
    if h.command != "HEAD": h.wfile.write(data)
class Front(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _do(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n) if n else b""
        note("FRONT", self)
        if self.command == "GET" and os.environ.get("FRONT_TAMPER") == "1" and any(self.path.startswith(p) for p in prefixes):
            code, hdrs, data = fetch("GET", self.path, self.headers, None); return answer(self, code, hdrs, data + b"\n")
        if self.command in ("GET", "HEAD") and any(self.path.startswith(p) for p in prefixes):
            key = secrets.token_hex(8); keys[key] = self.path
            leaf = self.path.split("?")[0].rsplit("/", 1)[-1]
            self.send_response(STATUS); self.send_header("Location", os.environ.get("FRONT_LOCATION") or f"{SCHEME}://{SHOST}:{sport}/store/{key}/{leaf}")
            self.send_header("Content-Length", "0"); self.end_headers(); return
        code, hdrs, data = fetch(self.command, self.path, self.headers, body)
        if "json" in (hdrs.get("Content-Type") or ""): data = data.replace(up.encode(), ME.encode())
        answer(self, code, hdrs, data)
    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _do
class Store(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _do(self):
        note("STORE", self)
        parts = self.path.split("?")[0].split("/")
        path = keys.get(parts[2]) if len(parts) > 2 else None
        if not path: return answer(self, 404, {}, b"")
        code, hdrs, data = fetch("GET", path, {}, None)
        answer(self, code, hdrs, data)
    do_GET = do_HEAD = _do
def server(port, handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    if TLS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(TLS + "/leaf.pem", TLS + "/leaf.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv
threading.Thread(target=server(sport, Store).serve_forever, daemon=True).start()
server(fport, Front).serve_forever()
