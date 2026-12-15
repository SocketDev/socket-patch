#!/usr/bin/env python3
"""A PyPI record for a pre-release or post-release, a requirements pin
spelled other ways, nothing installed. usage: prerows.py <bin> <work> <port>"""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import layouts as L
BIN, WORK, PORT = sys.argv[1], sys.argv[2], sys.argv[3]
ENV = lambda home: {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
       "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home, "NO_PROXY": "127.0.0.1,localhost"}
API = ["--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "fake-token", "--org", "test-org"]

def build(base, record, pin):
    shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.put(f"{root}/requirements.txt", f"six=={pin}\n")
    L.put(f"{root}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    os.makedirs(f"{root}/.venv/lib/python3.11/site-packages", exist_ok=True)
    L.py_stage(root, purl=f"pkg:pypi/six@{record}")
    return root, home

def run(root, home, args):
    return subprocess.run([BIN] + args, cwd=root, env=ENV(home), capture_output=True, text=True, timeout=120)

def ev(p):
    try: d = json.loads(p.stdout)
    except Exception: return f"(text) {p.stdout[:120]!r} {p.stderr[:200]!r}"
    e = [(x.get("action"), x.get("errorCode")) for x in d.get("events", [])]
    return f"{d.get('status')} {e}"

ROWS = [("1.16.0rc1", ["1.16.0rc1", "1.16.0RC1", "1.16rc1", "1.16.0-rc.1", "1.16.0c1", "1.16.0.rc1", "1.16.0rc01", "1.16.0rc2", "1.16.0"]),
        ("1.16.0.post1", ["1.16.0.post1", "1.16.0-1", "1.16.0post1", "1.16.post1", "1.16.0.post2"]),
        ("1.16.0.dev1", ["1.16.0.dev1", "1.16.0dev1", "1.16.dev1"]),
        ("1!1.16.0", ["1!1.16.0", "1!1.16", "1.16.0"]),
        ("1.16.0+local.1", ["1.16.0+local.1", "1.16.0+LOCAL-1", "1.16.0"])]
for record, pins in ROWS:
    print(f"record: pkg:pypi/six@{record}, nothing installed")
    for pin in pins:
        root, home = build(os.path.join(WORK, "a"), record, pin)
        a = run(root, home, ["apply", "--offline", "--json"])
        root, home = build(os.path.join(WORK, "p"), record, pin)
        p = run(root, home, ["scan", "--prune", "--mode", "agent", "--json", "--yes"] + API)
        left = sorted(json.load(open(f"{root}/.socket/manifest.json"))["patches"])
        print(f"  six=={pin:16} apply: exit {a.returncode} {ev(a)} | prune: exit {p.returncode} record {'kept' if left else 'DELETED'}")
