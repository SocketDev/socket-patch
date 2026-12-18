"""A scriptable release origin for scripts/install.sh rows.

usage: REPO=<checkout> origin.py <port> <reqlog> [json-scenario]
scenario keys: failures, cut_short, detours (dict suffix -> list/int),
  serves_latest_redirect, redirect_location, wrong_checksum, latest,
  latest_after_archive, no_content_length, chunked, close_early
"""
import http.server, json, os, sys, threading
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.environ['REPO'], 'scripts', 'tests'))
import test_install_sh as t

port = int(sys.argv[1]); reqlog = sys.argv[2]
sc = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
origin = t.Origin()
for k in ('failures', 'cut_short', 'detours'):
    if k in sc: setattr(origin, k, sc[k])
for k in ('serves_latest_redirect', 'redirect_location', 'wrong_checksum', 'latest', 'latest_after_archive'):
    if k in sc: setattr(origin, k, sc[k])
lock = threading.Lock()

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = sc.get('protocol', 'HTTP/1.0')
    def do_GET(self):
        with lock:
            status, headers, body = origin.answer(self.path)
            with open(reqlog, 'a') as f:
                f.write(f"{status} {self.path}\n")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        cut = status == 200 and origin.cuts_short(self.path)
        if not sc.get('no_content_length'):
            self.send_header("Content-Length", str(len(body)))
        if self.protocol_version == 'HTTP/1.1':
            self.send_header("Connection", "close")
        self.end_headers()
        if cut:
            body = body[:len(body) // 2]
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True
    do_HEAD = do_GET
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
print("ready", flush=True)
srv.serve_forever()
