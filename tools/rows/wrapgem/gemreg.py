#!/usr/bin/env python3
"""gemreg.py <port> <Gemfile.lock> [gem-dir]

A stand-in for rubygems.org's compact index, for a hosted gem undo
(`SOCKET_RUBYGEMS_URL=http://127.0.0.1:<port>`): `/info/<name>` for every
gem of the lock, with its dependencies and the lock's own sha256, and
`/gems/<file>` from <gem-dir> when given. Requests are printed.
"""
import re, sys, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, lock = int(sys.argv[1]), open(sys.argv[2]).read()
gemdir = sys.argv[3] if len(sys.argv) > 3 else None
specs, cur = {}, None
for line in lock.split("GEM\n", 1)[1].split("\n\n", 1)[0].splitlines():
    m = re.match(r"^    (\S+) \(([^)]+)\)$", line)
    if m:
        cur = (m.group(1), m.group(2)); specs[cur] = []
        continue
    m = re.match(r"^      (\S+)(?: \(([^)]+)\))?$", line)
    if m and cur:
        specs[cur].append((m.group(1), m.group(2) or ">= 0"))
sums = {(n, v): h for n, v, h in re.findall(r"^  (\S+) \(([^)]+)\) sha256=([0-9a-f]{64})$", lock, re.M)}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        print("GET", self.path, flush=True)
        m = re.match(r"^/info/([^/?]+)$", self.path)
        body = None
        if m:
            rows = [(k, d) for k, d in specs.items() if k[0] == m.group(1)]
            if rows:
                out = ["---"]
                for (n, v), deps in rows:
                    dep = ",".join(f"{a}:{b.replace(', ', '&')}" for a, b in deps)
                    out.append(f"{v} {dep}|checksum:{sums.get((n, v), '0' * 64)}")
                body = ("\n".join(out) + "\n").encode()
        elif gemdir and self.path.startswith("/gems/"):
            p = os.path.join(gemdir, os.path.basename(self.path))
            if os.path.isfile(p): body = open(p, "rb").read()
        if body is None:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_HEAD = do_GET

ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
