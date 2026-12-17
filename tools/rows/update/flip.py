#!/usr/bin/env python3
"""flip.py <api-port> <patch-port> <upstream-api> <upstream-patch> <mode-file>

A proxy in front of `socket-patch-bench serve`'s patch API and artifact
host. The mode file holds one word, read on every request:

  plain  pass through
  flip   every patch has another uuid (the first hex digit XOR 1): a pin
         of the plain run is `not_found`, and a replacement is on offer
  gone   every pinned uuid is `withdrawn` and no patch is on offer
  newer  the plain uuid is still granted and its flip is on offer
  flipb, newerb  as flip and newer, and the flipped patch carries other
         digests: every hash string of a flipped JSON answer has its first
         digit changed (`beforeHash` and `afterHash` are left alone)

The artifact host's address in a response is rewritten to this proxy's, in
every mode, so a pin written in one mode names the same host in another.
"""
import json
import re
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_PORT, PATCH_PORT = int(sys.argv[1]), int(sys.argv[2])
UP_API, UP_PATCH, MODE_FILE = sys.argv[3], sys.argv[4], sys.argv[5]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SUFFIX = re.compile(r"(socket\.)([0-9a-f]{8})(?![0-9a-f-])")


def flip_hex(s):
    return "%x" % (int(s[0], 16) ^ 1) + s[1:]


def flip(text):
    text = UUID.sub(lambda m: flip_hex(m.group(0)), text)
    return SUFFIX.sub(lambda m: m.group(1) + flip_hex(m.group(2)), text)


HASHKEY = re.compile(r"sha|hash|cksum|checksum|h1$|integrity", re.I)
PREFIX = re.compile(r"^(sha\d+[-:=]|h1:)?(.)(.*)$", re.S)


def other_digest(v):
    m = PREFIX.match(v)
    if not m:
        return v
    pre, first, rest = m.group(1) or "", m.group(2), m.group(3)
    if re.fullmatch(r"[0-9a-f]*", rest) and first in "0123456789abcdef":
        return pre + "%x" % (int(first, 16) ^ 1) + rest
    return pre + ("B" if first == "A" else "A") + rest


def other_bytes(node, inside=False):
    if isinstance(node, dict):
        return {k: (v if k in ("beforeHash", "afterHash") else
                    other_bytes(v, inside or bool(HASHKEY.search(k))))
                for k, v in node.items()}
    if isinstance(node, list):
        return [other_bytes(v, inside) for v in node]
    if inside and isinstance(node, str):
        return other_digest(node)
    return node


def other_bytes_text(text):
    try:
        return json.dumps(other_bytes(json.loads(text)))
    except ValueError:
        return text


def mode():
    try:
        return open(MODE_FILE).read().strip() or "plain"
    except OSError:
        return "plain"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream = None
    log = None

    def log_message(self, *a):
        pass

    def forward(self, method):
        m = mode()
        bytes_too = m in ("flipb", "newerb")
        m = {"flipb": "flip", "newerb": "newer"}.get(m, m)
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        path = self.path
        with self.log_lock:
            self.log.write(f"{m} {method} {path} {body[:400]!r}\n")
            self.log.flush()
        if m == "gone" and self.upstream == UP_API:
            route = path.split("?")[0]
            if method == "POST" and route.endswith("/patches/batch"):
                return self.reply(200, "application/json",
                                  json.dumps({"packages": [], "canAccessPaidPatches": True}).encode())
            if method == "POST" and route.endswith("/patches/package"):
                uuids = json.loads(body or b"{}").get("uuids", [])
                return self.reply(200, "application/json", json.dumps(
                    {"results": {u: {"status": "withdrawn"} for u in uuids}}).encode())
            if "/patches/by-package/" in path:
                return self.reply(200, "application/json",
                                  json.dumps({"patches": [], "canAccessPaidPatches": True}).encode())
        if m == "newer" and self.upstream == UP_API and method == "POST" \
                and path.split("?")[0].endswith("/patches/package"):
            # Ask about each uuid both ways: a new uuid (its flip is the
            # mock's) answers flipped, an old one (the mock's own) as it is.
            uuids = json.loads(body or b"{}").get("uuids", [])
            results = {}
            for spelled, flipped in ((uuids, False), ([flip(u) for u in uuids], True)):
                req = urllib.request.Request(self.upstream + path, method="POST",
                                             data=json.dumps({"uuids": spelled}).encode(),
                                             headers={"content-type": "application/json",
                                                      "authorization": self.headers.get("authorization", "")})
                with OPENER.open(req, timeout=30) as r:
                    text = r.read().decode().replace(UP_PATCH, f"http://127.0.0.1:{PATCH_PORT}")
                if flipped:
                    text = flip(text)
                    if bytes_too:
                        text = other_bytes_text(text)
                for u, ans in json.loads(text)["results"].items():
                    if ans.get("status") != "not_found" or u not in results:
                        results[u] = ans
            return self.reply(200, "application/json", json.dumps({"results": results}).encode())
        if m == "newer" and self.upstream == UP_PATCH:
            # An artifact of either uuid: try the path as asked, then flipped.
            for candidate in (path, flip(path)):
                req = urllib.request.Request(self.upstream + candidate, method=method)
                try:
                    with OPENER.open(req, timeout=30) as r:
                        return self.reply(r.status, r.headers.get("content-type", ""), r.read())
                except urllib.error.HTTPError as e:
                    last = e
            return self.reply(last.code, "text/plain", b"")
        if m == "newer" and self.upstream == UP_API and UUID.search(path.split("?")[0]):
            # A request that names one patch (its view): the plain uuid as
            # asked, else the flipped one.
            hdrs = {k: v for k, v in self.headers.items()
                    if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
            req = urllib.request.Request(self.upstream + path, data=body or None, method=method, headers=hdrs)
            try:
                with OPENER.open(req, timeout=30) as r:
                    text = r.read().decode().replace(UP_PATCH, f"http://127.0.0.1:{PATCH_PORT}")
                    return self.reply(r.status, r.headers.get("content-type", ""), text.encode())
            except urllib.error.HTTPError:
                pass
        if m in ("flip", "newer"):
            path = flip(path)
            if body:
                body = flip(body.decode("utf-8")).encode()
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
        req = urllib.request.Request(self.upstream + path, data=body or None,
                                     method=method, headers=headers)
        try:
            with OPENER.open(req, timeout=30) as r:
                status, ctype, out = r.status, r.headers.get("content-type", ""), r.read()
        except urllib.error.HTTPError as e:
            status, ctype, out = e.code, e.headers.get("content-type", ""), e.read()
        if "json" in ctype or ctype.startswith("text/"):
            text = out.decode("utf-8")
            text = text.replace(UP_PATCH, f"http://127.0.0.1:{PATCH_PORT}")
            if m in ("flip", "newer"):
                text = flip(text)
                if bytes_too and "json" in ctype and self.upstream == UP_API:
                    text = other_bytes_text(text)
            out = text.encode()
        self.reply(status, ctype or "application/octet-stream", out)

    def reply(self, status, ctype, out):
        self.send_response(status)
        self.send_header("content-type", ctype)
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


def serve(port, upstream, log):
    lock = threading.Lock()
    handler = type("H", (Handler,), {"upstream": upstream, "log": log, "log_lock": lock})
    ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()


log = open(MODE_FILE + ".log", "a")
threading.Thread(target=serve, args=(PATCH_PORT, UP_PATCH, log), daemon=True).start()
print("ready", flush=True)
serve(API_PORT, UP_API, log)
