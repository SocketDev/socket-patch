import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def _a(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n) if n else b''
        open(sys.argv[2], 'a').write('%s %s %d bytes\n' % (self.command, self.path.split('?')[0], len(body)))
        self.send_response(500); self.end_headers(); self.wfile.write(b'stub')
    do_GET = do_POST = do_PUT = _a
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
