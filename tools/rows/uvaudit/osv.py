#!/usr/bin/env python3
"""A stand-in for the OSV API on one loopback port, for `uv audit --service-url`.

usage: osv.py <port> <log> [<name>==<version> ...]

Every request is appended to <log> as one JSON line (method, path, body).
A query for a listed name and version gets one made-up advisory
(OSV-TEST-<NAME>), anything else gets none. Serves /v1/query,
/v1/querybatch and /v1/vulns/<id>.
"""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, LOG = int(sys.argv[1]), sys.argv[2]
VULN = {}
for spec in sys.argv[3:]:
    n, v = spec.split("==")
    VULN[(n.lower(), v)] = "OSV-TEST-" + n.upper()

def record(vid, name, version):
    return {"id": vid, "modified": "2026-01-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
            "summary": "stand-in advisory for " + name, "details": "stand-in",
            "affected": [{"package": {"name": name, "ecosystem": "PyPI"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "99.0"}]}],
                          "versions": [version]}]}

def answer(q, full):
    p = q.get("package") or {}
    key = ((p.get("name") or "").lower(), q.get("version") or "")
    vid = VULN.get(key)
    if not vid:
        return {}
    return {"vulns": [record(vid, key[0], key[1]) if full else {"id": vid, "modified": "2026-01-01T00:00:00Z"}]}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def _log(self, body):
        with open(LOG, "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "body": body}) + "\n")
    def do_GET(self):
        self._log(None)
        if self.path.startswith("/v1/vulns/"):
            vid = self.path.rsplit("/", 1)[1]
            for (n, v), i in VULN.items():
                if i == vid:
                    return self._send(200, record(i, n, v))
        self._send(404, {"code": 5, "message": "not found"})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {"unparsed": raw.decode("utf-8", "replace")}
        self._log(body)
        if self.path.rstrip("/").endswith("/querybatch"):
            return self._send(200, {"results": [answer(q, False) for q in body.get("queries", [])]})
        if self.path.rstrip("/").endswith("/query"):
            return self._send(200, answer(body, True))
        self._send(404, {"code": 5, "message": "not found"})

ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
