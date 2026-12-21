import sys, json
from http.server import BaseHTTPRequestHandler, HTTPServer
port, status, log = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
class H(BaseHTTPRequestHandler):
    def _go(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n).decode('utf-8', 'replace')
        with open(log, 'a') as f:
            f.write(json.dumps({'method': self.command, 'path': self.path, 'auth': self.headers.get('Authorization'), 'body': body}) + '\n')
        self.send_response(status); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(b'{}')
    do_POST = do_GET = _go
    def log_message(self, *a): pass
HTTPServer(('127.0.0.1', port), H).serve_forever()
