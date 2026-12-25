#!/usr/bin/env python3
"""drive.py <proxydiff binary>: which listener answers a GET, the proxy or the target, under
reqwest 0.12.28 and 0.13.5, for a matrix of proxy variables and hosts. Prints the rows where the
two releases differ and a count. Both listeners are on loopback and stop with the script."""
import os, subprocess, sys, threading, socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
BIN = sys.argv[1]
def serve(body):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            b = body.encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def log_message(self, *a): pass
    s = ThreadingHTTPServer(("0.0.0.0", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); return s.server_address[1]
PROXY, TARGET = serve("proxy"), serve("direct")
P = f"http://127.0.0.1:{PROXY}"
hosts = [("127.0.0.1", None), ("localhost", None), ("127.0.0.2", None), ("api.example.com", "api.example.com"), ("example.com", "example.com"),
         ("sub.api.example.com", "sub.api.example.com"), ("notexample.com", "notexample.com"), ("API.Example.COM", "api.example.com"), ("internal", "internal")]
no_proxy = [None, "", "*", "example.com", ".example.com", "*.example.com", "api.example.com", "API.EXAMPLE.COM", "example.com.", "api.example.com:%d" % TARGET,
            "api.example.com:1", "example.com:%d" % TARGET, "127.0.0.1", "127.0.0.0/8", "127.0.0.1/32", "127.0.0.2", "localhost", ".localhost", "LOCALHOST",
            " example.com , localhost ", "example.com,", ",example.com", "foo,example.com", "http://example.com", "https://example.com", "internal", ".internal", "*.com", "com", ".com",
            "example.com;localhost", "example.com localhost", "127.0.0.1:%d" % TARGET, "localhost:%d" % TARGET, "[::1]", "::1", "0.0.0.0/0", "127.0.0.0/255.0.0.0", "127.*", "127.", "*example.com", "api.*"]
base = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "request_method")}
def run(ver, env, host, resolve):
    url = f"http://{host}:{TARGET}/"
    a = [BIN, ver, url] + ([resolve] if resolve else [])
    try: return subprocess.run(a, env=env, capture_output=True, text=True, timeout=20).stdout.strip() or "no-output"
    except subprocess.TimeoutExpired: return "hang"
rows = 0; diffs = []
def case(label, env):
    global rows
    for host, resolve in hosts:
        a, b = run("12", env, host, resolve), run("13", env, host, resolve); rows += 1
        if a != b: diffs.append((label, host, a, b))
for np in no_proxy:
    for var in ("NO_PROXY", "no_proxy"):
        env = dict(base, HTTP_PROXY=P)
        if np is not None: env[var] = np
        case(f"HTTP_PROXY, {var}={np!r}", env)
        if np is None: break
# which variable names a proxy
for label, extra in [("http_proxy (lower)", {"http_proxy": P}), ("ALL_PROXY", {"ALL_PROXY": P}), ("all_proxy", {"all_proxy": P}), ("HTTPS_PROXY only", {"HTTPS_PROXY": P}),
                     ("HTTP_PROXY under REQUEST_METHOD", {"HTTP_PROXY": P, "REQUEST_METHOD": "GET"}), ("http_proxy under REQUEST_METHOD", {"http_proxy": P, "REQUEST_METHOD": "GET"}),
                     ("HTTP_PROXY and NO_PROXY=* and no_proxy=''", {"HTTP_PROXY": P, "NO_PROXY": "*", "no_proxy": ""}), ("NO_PROXY='' and no_proxy=*", {"HTTP_PROXY": P, "NO_PROXY": "", "no_proxy": "*"}),
                     ("HTTP_PROXY without a scheme", {"HTTP_PROXY": f"127.0.0.1:{PROXY}"}), ("HTTP_PROXY empty", {"HTTP_PROXY": ""}), ("HTTP_PROXY with a path", {"HTTP_PROXY": P + "/x"}),
                     ("HTTP_PROXY with credentials", {"HTTP_PROXY": f"http://u:p@127.0.0.1:{PROXY}"}), ("ALL_PROXY and NO_PROXY=example.com", {"ALL_PROXY": P, "NO_PROXY": "example.com"})]:
    case(label, dict(base, **extra))
print(f"{rows} rows, {len(diffs)} differ between 0.12.28 and 0.13.5")
for d in diffs: print("  %-52s %-22s 0.12.28: %-14s 0.13.5: %s" % d)
# a sample of agreeing rows, for the record
for np in ["example.com", ".example.com", "*.example.com", "127.0.0.0/8", "*"]:
    env = dict(base, HTTP_PROXY=P, NO_PROXY=np)
    print("  both: NO_PROXY=%-16s %s" % (np, "  ".join(f"{h}={run('13', env, h, r)}" for h, r in hosts)))
