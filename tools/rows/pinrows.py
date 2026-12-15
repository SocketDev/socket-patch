#!/usr/bin/env python3
"""A PyPI record keyed as the registry publishes the release (1.16.0),
a requirements pin spelled four ways, nothing installed."""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import layouts as L
BIN, WORK, PORT = sys.argv[1], sys.argv[2], sys.argv[3]
ENV = lambda home: {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
       "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home, "NO_PROXY": "127.0.0.1,localhost"}
API = ["--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "fake-token", "--org", "test-org"]

def build(base, pin, installed=None):
    shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.put(f"{root}/requirements.txt", f"six=={pin}\n")
    L.put(f"{root}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    os.makedirs(f"{root}/.venv/lib/python3.11/site-packages", exist_ok=True)
    if installed: L.py_install(root, version=installed)
    L.py_stage(root)
    return root, home

def records(root):
    return sorted(json.load(open(f"{root}/.socket/manifest.json"))["patches"])

def run(root, home, args):
    return subprocess.run([BIN] + args, cwd=root, env=ENV(home), capture_output=True, text=True, timeout=120)

def ev(p):
    try: d = json.loads(p.stdout)
    except Exception: return f"(text) {p.stdout[:120]!r} {p.stderr[:200]!r}"
    e = [(x.get("action"), x.get("errorCode"), x.get("reason")) for x in d.get("events", [])]
    return f"{d.get('status')} {e}" + (f" gc={ {k: v for k, v in (d.get('gc') or {}).items() if v} }" if d.get("gc") else "")

print("record: pkg:pypi/six@1.16.0, nothing installed")
for pin in ["1.16.0", "1.16", "1.16.0.0", "01.16.0", "1.15.0"]:
    root, home = build(os.path.join(WORK, "apply-" + pin), pin)
    p = run(root, home, ["apply", "--offline", "--json"])
    print(f"apply          six=={pin:9} exit {p.returncode} {ev(p)}")
    root, home = build(os.path.join(WORK, "check-" + pin), pin)
    p = run(root, home, ["apply", "--check", "--offline", "--json"])
    print(f"apply --check  six=={pin:9} exit {p.returncode} {ev(p)}")
    for mode in (["scan", "--prune", "--mode", "agent"], ["scan", "--prune", "--mode", "agent", "--dry-run"], ["scan", "--mode", "agent"]):
        root, home = build(os.path.join(WORK, "scan-" + pin), pin)
        p = run(root, home, mode + ["--json", "--yes"] + API)
        try:
            d = json.loads(p.stdout)
            brief = {k: d.get(k) for k in ("status", "scannedPackages", "lockfileOnlyPackages")}
            brief["gc"] = {k: v for k, v in (d.get("gc") or {}).items() if v}
            brief["warnings"] = [w.get("code") for w in d.get("warnings", [])] if isinstance(d.get("warnings"), list) else None
            brief["stale"] = d.get("stalePatches") or d.get("stale")
        except Exception:
            brief = f"(text) {p.stdout[:200]!r} {p.stderr[:200]!r}"
        print(f"{' '.join(mode[:2] + mode[4:]):22} six=={pin:9} exit {p.returncode} {brief} | records after: {records(root)}")
