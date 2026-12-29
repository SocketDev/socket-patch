#!/usr/bin/env python3
"""sink.py <log> <port>...: answer 404 on each port and append '<port> <path>' to <log>."""
import sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log = sys.argv[1]
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        with open(log, "a") as f: f.write(f"{self.server.server_port} {self.path}\n")
        self.send_response(404); self.send_header("content-length", "2"); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
servers = [ThreadingHTTPServer(("127.0.0.1", int(p)), H) for p in sys.argv[2:]]
for s in servers[1:]: threading.Thread(target=s.serve_forever, daemon=True).start()
servers[0].serve_forever()
