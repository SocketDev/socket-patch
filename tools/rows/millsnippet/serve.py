#!/usr/bin/env python3
"""A static Maven repository on loopback that logs each request path.
usage: serve.py <port> <root> <log>"""
import http.server, sys, functools, os
port, root, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        with open(log, "a") as f:
            f.write("%s %s\n" % (self.command, self.path))
    def do_HEAD(self):
        super().do_HEAD()
http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(H, directory=root)).serve_forever()
