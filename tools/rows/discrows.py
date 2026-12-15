#!/usr/bin/env python3
"""Lock-only discovery of a PyPI pin under each spelling: what the scan
asks the patch API, and whether it finds the patch.
usage: discrows.py <bin> <work> <port> <log> <release> <pin>..."""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import layouts as L
BIN, WORK, PORT, LOG, RELEASE = sys.argv[1:6]
PINS = sys.argv[6:]
ENV = lambda home: {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
       "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home, "NO_PROXY": "127.0.0.1,localhost"}
API = ["--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "fake-token", "--org", "test-org"]

def build(base, pin, installed):
    shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.put(f"{root}/requirements.txt", f"six=={pin}\n")
    L.put(f"{root}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    os.makedirs(f"{root}/.venv/lib/python3.11/site-packages", exist_ok=True)
    if installed: L.py_install(root, version=RELEASE)
    return root, home

print(f"the patch API holds pkg:pypi/six@{RELEASE}")
for pin in PINS:
    for installed in (False, True):
        root, home = build(os.path.join(WORK, "d"), pin, installed)
        open(LOG, "w").close()
        p = subprocess.run([BIN, "scan", "--mode", "agent", "--json"] + API, cwd=root, env=ENV(home), capture_output=True, text=True, timeout=120)
        try:
            d = json.loads(p.stdout)
            found = [(k["purl"], len(k.get("patches", []))) for k in d.get("packages", [])]
            brief = f"scanned {d.get('scannedPackages')} lockfileOnly {d.get('lockfileOnlyPackages')} found {found}"
        except Exception:
            brief = f"(text) {p.stdout[:200]!r} {p.stderr[:200]!r}"
        asked = [l.split(" ", 2)[2].strip() for l in open(LOG) if l.startswith("POST batch")]
        print(f"  six=={pin:14} {'installed   ' if installed else 'not installed'} exit {p.returncode} {brief} | asked {asked}")
