#!/usr/bin/env python3
"""two.py <api-port> <patch-port> <A-api> <A-patch> <B-api> <B-patch> <mode-file>

A proxy in front of two `socket-patch-bench serve` instances of one fixture:
A serves the patches as built, B the same patches with other bytes (a bench
built with a salt in its patched sources). B's patches are shown under a
second uuid (the first hex digit XOR 1), so they are newer patches of the
same packages. The mode file holds one word, read on every request:

  plain   A, as it is
  flipB   only B's patches exist: a pin of the plain run is `not_found`
  newerB  A's uuids are still granted and B's patches are on offer
"""
import json
import re
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_PORT, PATCH_PORT = int(sys.argv[1]), int(sys.argv[2])
A_API, A_PATCH, B_API, B_PATCH, MODE_FILE = sys.argv[3:8]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SUFFIX = re.compile(r"(socket\.)([0-9a-f]{8})(?![0-9a-f-])")
HERE = f"http://127.0.0.1:{PATCH_PORT}"


def flip_hex(s):
    return "%x" % (int(s[0], 16) ^ 1) + s[1:]


def flip(text):
    text = UUID.sub(lambda m: flip_hex(m.group(0)), text)
    return SUFFIX.sub(lambda m: m.group(1) + flip_hex(m.group(2)), text)


def mode():
    try:
        return open(MODE_FILE).read().strip() or "plain"
    except OSError:
        return "plain"


def fetch(base, path, method, body, headers):
    req = urllib.request.Request(base + path, data=body or None, method=method, headers=headers)
    try:
        with OPENER.open(req, timeout=30) as r:
            return r.status, r.headers.get("content-type", ""), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("content-type", ""), e.read()


def textual(ctype):
    return "json" in ctype or ctype.startswith("text/")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    api = False
    log = None

    def log_message(self, *a):
        pass

    def via(self, side, path, method, body, headers, flipped):
        base = {("A", True): A_API, ("A", False): A_PATCH, ("B", True): B_API, ("B", False): B_PATCH}[(side, self.api)]
        if flipped:
            path = flip(path)
            body = flip(body.decode()).encode() if body else body
        status, ctype, out = fetch(base, path, method, body, headers)
        if textual(ctype):
            text = out.decode().replace(A_PATCH, HERE).replace(B_PATCH, HERE)
            out = (flip(text) if flipped else text).encode()
        return status, ctype, out

    def forward(self, method):
        m = mode()
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        path = self.path
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
        with self.log_lock:
            self.log.write(f"{m} {'api' if self.api else 'patch'} {method} {path} {body[:300]!r}\n")
            self.log.flush()
        if m == "plain":
            return self.reply(*self.via("A", path, method, body, headers, False))
        if m == "flipB":
            return self.reply(*self.via("B", path, method, body, headers, True))
        # newerB
        if self.api and method == "POST" and path.split("?")[0].endswith("/patches/package"):
            results = {}
            for side, flipped in (("A", False), ("B", True)):
                _, _, out = self.via(side, path, method, body, headers, flipped)
                for u, ans in json.loads(out)["results"].items():
                    if ans.get("status") != "not_found" or u not in results:
                        results[u] = ans
            return self.reply(200, "application/json", json.dumps({"results": results}).encode())
        if self.api and UUID.search(path):
            # A request that names one patch (its view): A's as asked, else B's.
            status, ctype, out = self.via("A", path, method, body, headers, False)
            if status >= 400:
                status, ctype, out = self.via("B", path, method, body, headers, True)
            return self.reply(status, ctype, out)
        if self.api:
            return self.reply(*self.via("B", path, method, body, headers, True))
        # The artifact host: a path of A's uuid as asked, else B's flipped.
        status, ctype, out = self.via("A", path, method, body, headers, False)
        if status >= 400:
            status, ctype, out = self.via("B", path, method, body, headers, True)
        self.reply(status, ctype, out)

    def reply(self, status, ctype, out):
        self.send_response(status)
        self.send_header("content-type", ctype or "application/octet-stream")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    def do_GET(self):
        self.forward("GET")

    def do_POST(self):
        self.forward("POST")

    def do_HEAD(self):
        self.forward("HEAD")


def serve(port, api, log):
    lock = threading.Lock()
    handler = type("H", (Handler,), {"api": api, "log": log, "log_lock": lock})
    ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()


log = open(MODE_FILE + ".log", "a")
threading.Thread(target=serve, args=(PATCH_PORT, False, log), daemon=True).start()
print("ready", flush=True)
serve(API_PORT, True, log)
