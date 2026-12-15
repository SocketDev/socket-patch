#!/usr/bin/env python3
"""An applied PyPI record (pkg:pypi/six@1.16.0), then an undo named by each
spelling of the release. usage: idrows.py <bin> <work>"""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
BIN, WORK = sys.argv[1:3]
import layouts as L
ENV = lambda home: {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
       "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home,
       "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}
def build(base):
    shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.py_plain(root)
    return root, home
def run(root, home, args):
    return subprocess.run([BIN] + args, cwd=root, env=ENV(home), capture_output=True, text=True, timeout=120)
def ev(p):
    try: d = json.loads(p.stdout)
    except Exception: return f"(text) {p.stdout[:160]!r} {p.stderr[:240]!r}"
    e = [(x.get("action"), x.get("purl"), x.get("errorCode") or x.get("reason")) for x in d.get("events", [])]
    err = d.get("error")
    return f"{d.get('status')} {e} {err if err else ''}"
def state(root):
    mod = open(f"{root}/.venv/lib/python3.11/site-packages/six.py", "rb").read()
    recs = sorted(json.load(open(f"{root}/.socket/manifest.json"))["patches"]) if os.path.exists(f"{root}/.socket/manifest.json") else []
    return f"module {'PATCHED' if mod == L.PY_AFTER else 'original' if mod == L.PY_BEFORE else 'OTHER'} records {recs}"
for ident in ["pkg:pypi/six@1.16.0", "pkg:pypi/six@1.16", "pkg:pypi/six@1.16.0.0", "pkg:pypi/Six@1.16.0", "pkg:pypi/six", "pkg:pypi/six@1.15.0"]:
    for cmd in (["rollback", ident, "--yes", "--offline", "--json"], ["remove", ident, "--yes", "--offline", "--json"]):
        root, home = build(os.path.join(WORK, "id"))
        a = run(root, home, ["apply", "--offline", "--json"])
        assert a.returncode == 0, (a.stdout, a.stderr)
        p = run(root, home, cmd)
        print(f"{cmd[0]:8} {ident:24} exit {p.returncode} {ev(p)[:230]} | {state(root)}")
