#!/usr/bin/env python3
"""npmreg.py <port> <pnpm-lock.yaml | vlt-lock.json>...: a stand-in npm registry for the hosted undo.
Answers GET /<name>/<version> (and /<name>) with the integrity the given locks hold for that release,
so `rollback` can restore a pin to its upstream entry without the public registry."""
import sys, re, json, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port = int(sys.argv[1]); known = {}
for path in sys.argv[2:]:
    text = open(path).read()
    if path.endswith('.json'):
        for key, node in json.load(open(path)).get('nodes', {}).items():
            m = re.match(r'^~npm~.+@([^@]+)$', key)
            if m and isinstance(node, list) and len(node) > 2 and isinstance(node[1], str) and isinstance(node[2], str):
                known[(node[1], m.group(1))] = node[2]
    else:
        for m in re.finditer(r"^  '?((?:@[^/\s']+/)?[^@\s']+)@([^\s':(]+)[^\n]*'?:\n    resolution: \{integrity: ([^,}\s]+)", text, re.M):
            known[(m.group(1), m.group(2))] = m.group(3)
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = urllib.parse.unquote(self.path).strip('/').split('/')
        if parts and parts[0].startswith('@') and len(parts) > 1:
            parts = [parts[0] + '/' + parts[1]] + parts[2:]
        name = parts[0] if parts else ''
        def doc(v):
            base = name.split('/')[-1]
            return {'name': name, 'version': v, 'dist': {'integrity': known[(name, v)],
                    'tarball': 'https://registry.npmjs.org/%s/-/%s-%s.tgz' % (name, base, v)}}
        if len(parts) == 2 and (name, parts[1]) in known:
            body = json.dumps(doc(parts[1])).encode(); code = 200
        elif len(parts) == 1 and any(n == name for n, _ in known):
            body = json.dumps({'name': name, 'versions': {v: doc(v) for n, v in known if n == name}}).encode(); code = 200
        else:
            body = b'{"error":"not found"}'; code = 404
        self.send_response(code); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
print(len(known), 'releases', flush=True)
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
