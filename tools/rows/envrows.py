#!/usr/bin/env python3
"""Rows: which commands reach the network under each spelling of the
offline / telemetry switches. A local listener stands in for the API,
the proxy and the update host, and counts what arrives."""
import http.server, json, os, shutil, subprocess, sys, tempfile, threading

BIN = sys.argv[1]
hits = []

class H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        hits.append((self.command, self.path, self.headers.get("authorization"), body[:200]))
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")
    do_GET = do_POST = do_PUT = do_HEAD = _any
    def log_message(self, *a):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{port}"

def project():
    d = tempfile.mkdtemp(prefix="envrows-")
    os.makedirs(os.path.join(d, ".socket"))
    with open(os.path.join(d, "package.json"), "w") as f:
        f.write('{"name":"p","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n')
    with open(os.path.join(d, "package-lock.json"), "w") as f:
        json.dump({"name": "p", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
                   "packages": {"": {"name": "p", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}},
                                "node_modules/left-pad": {"version": "1.3.0",
                                    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                                    "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bzwCB1VkHzOv3JmMPEDnQbkr5DNV9VABsGA=="}}}, f)
    nm = os.path.join(d, "node_modules", "left-pad")
    os.makedirs(nm)
    with open(os.path.join(nm, "package.json"), "w") as f:
        f.write('{"name":"left-pad","version":"1.3.0"}\n')
    with open(os.path.join(nm, "index.js"), "w") as f:
        f.write("module.exports = 1\n")
    return d

def run(argv, env_extra):
    d = project()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SOCKET_") and k not in ("VITEST", "DO_NOT_TRACK", "CI", "GITHUB_ACTIONS")}
    for k in list(env):
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            del env[k]
    env.update({"SOCKET_API_URL": base, "SOCKET_PROXY_URL": base, "SOCKET_NO_CONFIG": "1",
                "SOCKET_UPDATE_BASE_URL": base, "SOCKET_API_TOKEN": "row-token", "SOCKET_ORG_SLUG": "acme",
                "HOME": d, "NO_PROXY": "127.0.0.1", "SOCKET_TELEMETRY_GRACE_MS": "3000"})
    env.update(env_extra)
    hits.clear()
    p = subprocess.run([BIN, *argv, "--cwd", d], env=env, capture_output=True, text=True, timeout=120)
    got = [(m, path.split("?")[0], bool(a)) for m, path, a, _ in hits]
    shutil.rmtree(d, ignore_errors=True)
    return p.returncode, got, (p.stderr.strip().splitlines() or [""])[-1][:110]

COMMANDS = [
    ["apply"], ["apply", "--check"], ["list"], ["vex"], ["scan"], ["scan", "--mode", "agent"],
    ["get", "pkg:npm/left-pad@1.3.0"], ["rollback"], ["remove", "pkg:npm/left-pad@1.3.0"],
    ["repair"], ["show", "pkg:npm/left-pad@1.3.0"], ["vendor", "--check"], ["vendor"],
]
SWITCHES = [
    ("(none)", [], {}),
    ("--offline", ["--offline"], {}),
    ("SOCKET_OFFLINE=1", [], {"SOCKET_OFFLINE": "1"}),
    ("SOCKET_OFFLINE=yes", [], {"SOCKET_OFFLINE": "yes"}),
    ("SOCKET_OFFLINE=TRUE", [], {"SOCKET_OFFLINE": "TRUE"}),
    ("--no-telemetry", ["--no-telemetry"], {}),
    ("SOCKET_TELEMETRY_DISABLED=yes", [], {"SOCKET_TELEMETRY_DISABLED": "yes"}),
    ("SOCKET_TELEMETRY_DISABLED=on", [], {"SOCKET_TELEMETRY_DISABLED": "on"}),
]

for cmd in COMMANDS:
    for label, flags, env in SWITCHES:
        code, got, last = run(cmd + flags, env)
        paths = sorted({f"{m} {p}{' +auth' if a else ''}" for m, p, a in got})
        print(f"{' '.join(cmd):38} {label:30} exit {code}  requests {len(got)}  {paths}  | {last}")
    print()
