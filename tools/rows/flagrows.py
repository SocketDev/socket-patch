#!/usr/bin/env python3
"""Rows: do --api-url / --api-token / --org / --proxy-url win over the
environment on every request a command sends, telemetry included?
Listener A is what the flags name, listener B what the environment names."""
import http.server, json, os, shutil, subprocess, sys, tempfile, threading

BIN = sys.argv[1]

def listener(tag, hits):
    class H(http.server.BaseHTTPRequestHandler):
        def _any(self):
            n = int(self.headers.get("content-length") or 0)
            if n: self.rfile.read(n)
            hits.append((tag, self.command, self.path.split("?")[0], self.headers.get("authorization") or ""))
            self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers()
            self.wfile.write(b"{}")
        do_GET = do_POST = do_PUT = do_HEAD = _any
        def log_message(self, *a): pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}"

hits = []
A = listener("A", hits); B = listener("B", hits)

def project():
    d = tempfile.mkdtemp(prefix="envrows-")
    os.makedirs(os.path.join(d, ".socket"))
    open(os.path.join(d, "package.json"), "w").write('{"name":"p","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n')
    json.dump({"name": "p", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
               "packages": {"": {"name": "p", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}},
                            "node_modules/left-pad": {"version": "1.3.0",
                                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                                "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bzwCB1VkHzOv3JmMPEDnQbkr5DNV9VABsGA=="}}},
              open(os.path.join(d, "package-lock.json"), "w"))
    nm = os.path.join(d, "node_modules", "left-pad"); os.makedirs(nm)
    open(os.path.join(nm, "package.json"), "w").write('{"name":"left-pad","version":"1.3.0"}\n')
    open(os.path.join(nm, "index.js"), "w").write("module.exports = 1\n")
    return d

def run(argv, env_extra, flags):
    d = project()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SOCKET_") and k not in ("VITEST", "DO_NOT_TRACK", "CI", "GITHUB_ACTIONS")
           and k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env.update({"SOCKET_NO_CONFIG": "1", "HOME": d, "NO_PROXY": "127.0.0.1", "SOCKET_TELEMETRY_GRACE_MS": "3000",
                "SOCKET_UPDATE_BASE_URL": B})
    env.update(env_extra)
    hits.clear()
    p = subprocess.run([BIN, *argv, *flags, "--cwd", d], env=env, capture_output=True, text=True, timeout=120)
    got = sorted({f"{t}:{m} {path} [{auth.replace('Bearer ', '')[:24]}]" for t, m, path, auth in hits})
    shutil.rmtree(d, ignore_errors=True)
    return p.returncode, got, (p.stderr.strip().splitlines() or [""])[-1][:90]

COMMANDS = [["list"], ["vex"], ["scan"], ["scan", "--mode", "agent"], ["get", "pkg:npm/left-pad@1.3.0"],
            ["remove", "pkg:npm/left-pad@1.3.0"], ["show", "pkg:npm/left-pad@1.3.0"],
            ["get", "--id", "not-a-uuid"], ["scan", "--mode", "hosted", "--global"]]
ENV_B = {"SOCKET_API_URL": B, "SOCKET_PROXY_URL": B, "SOCKET_API_TOKEN": "env-token", "SOCKET_ORG_SLUG": "envorg"}
ROWS = [
    ("flags over env (url, token, org)", ENV_B, ["--api-url", A, "--api-token", "flag-token", "--org", "flagorg"]),
    ("flag url only, env token+org", ENV_B, ["--api-url", A]),
    ("peer alias env only", {"SOCKET_CLI_API_BASE_URL": A, "SOCKET_CLI_API_TOKEN": "peer-token", "SOCKET_CLI_ORG_SLUG": "peerorg", "SOCKET_PROXY_URL": B}, []),
    ("SOCKET_NO_API_TOKEN=1, env token", {**ENV_B, "SOCKET_NO_API_TOKEN": "1"}, []),
    ("SOCKET_CLI_NO_API_TOKEN=yes, env token", {**ENV_B, "SOCKET_CLI_NO_API_TOKEN": "yes"}, []),
    ("no token: --proxy-url A over env B", {"SOCKET_PROXY_URL": B}, ["--proxy-url", A]),
]
for cmd in COMMANDS:
    for label, env, flags in ROWS:
        code, got, last = run(cmd, env, flags)
        print(f"{' '.join(cmd):32} {label:40} exit {code}  {got}")
    print()
print("A =", A, " B =", B)
