#!/usr/bin/env python3
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import layouts as L
BIN, WORK, PORT = sys.argv[1], sys.argv[2], sys.argv[3]
ENV = lambda home: {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
       "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home, "NO_PROXY": "127.0.0.1,localhost"}
API = ["--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "fake-token", "--org", "test-org"]
def build(name, reqs, purl="pkg:pypi/six@1.16.0"):
    base = os.path.join(WORK, name); shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.put(f"{root}/requirements.txt", reqs)
    L.put(f"{root}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    os.makedirs(f"{root}/.venv/lib/python3.11/site-packages", exist_ok=True)
    L.py_stage(root, purl=purl)
    return root, home
def records(root): return sorted(json.load(open(f"{root}/.socket/manifest.json"))["patches"])
def run(root, home, args): return subprocess.run([BIN] + args, cwd=root, env=ENV(home), capture_output=True, text=True, timeout=120)
def six(root):
    p = f"{root}/.venv/lib/python3.11/site-packages/six.py"
    return "absent" if not os.path.exists(p) else "PATCHED" if open(p, "rb").read() == L.PY_AFTER else "unpatched"

print("-- plain text, the pin six==1.16, nothing installed")
root, home = build("text-apply", "six==1.16\n")
p = run(root, home, ["apply", "--offline"]); print(f"apply: exit {p.returncode}\n  stdout: {p.stdout.strip()}\n  stderr: {p.stderr.strip()}")
root, home = build("text-scan", "six==1.16\n")
p = run(root, home, ["scan", "--mode", "agent", "--yes"] + API); print(f"scan: exit {p.returncode}\n  stdout: {p.stdout.strip()[-600:]}\n  stderr: {p.stderr.strip()[-600:]}")
root, home = build("text-prune", "six==1.16\n")
p = run(root, home, ["scan", "--mode", "agent", "--prune", "--yes"] + API); print(f"scan --prune: exit {p.returncode}\n  stdout: {p.stdout.strip()[-700:]}\n  stderr: {p.stderr.strip()[-600:]}\n  records after: {records(root)}; blobs: {os.listdir(root + '/.socket/blobs') if os.path.isdir(root + '/.socket/blobs') else 'none'}")
print("-- then the install and apply")
L.py_install(root)
p = run(root, home, ["apply", "--offline"]); print(f"apply after pip install: exit {p.returncode}\n  stdout: {p.stdout.strip()}\n  stderr: {p.stderr.strip()}\n  six.py: {six(root)}")
print("-- control, the pin six==1.16.0")
root, home = build("ctl-prune", "six==1.16.0\n")
p = run(root, home, ["scan", "--mode", "agent", "--prune", "--yes"] + API); print(f"scan --prune: exit {p.returncode}; records after: {records(root)}")
L.py_install(root)
p = run(root, home, ["apply", "--offline"]); print(f"apply after pip install: exit {p.returncode}; six.py: {six(root)}")
print("-- the release published short, pinned long: record pkg:pypi/six@1.16, the pin six==1.16.0")
root, home = build("rev-apply", "six==1.16.0\n", purl="pkg:pypi/six@1.16")
p = run(root, home, ["apply", "--offline", "--json"]); d = json.loads(p.stdout); print(f"apply: exit {p.returncode} {d['status']} {[e.get('reason') for e in d['events']]}")
root, home = build("rev-prune", "six==1.16.0\n", purl="pkg:pypi/six@1.16")
p = run(root, home, ["scan", "--mode", "agent", "--prune", "--yes", "--json"] + API); print(f"scan --prune: exit {p.returncode}; records after: {records(root)}")
print("-- a marker-gated pin beside an installed package (not an all-miss run)")
root, home = build("mixed", "six==1.16 ; sys_platform == 'win32'\nalpha==1.0.0\n")
L.py_install(root, dist="alpha", version="1.0.0", module="alpha.py")
L.stage(f"{root}/.socket", purl="pkg:pypi/alpha@1.0.0", uuid="55555555-5555-4555-8555-555555555555", files={"alpha.py": (L.PY_BEFORE, L.PY_AFTER)})
p = run(root, home, ["apply", "--offline", "--json"]); d = json.loads(p.stdout); print(f"apply: exit {p.returncode} {d['status']} {[(e.get('action'), e.get('purl'), e.get('reason')) for e in d['events']]}")
p = run(root, home, ["scan", "--mode", "agent", "--prune", "--yes", "--json"] + API); print(f"scan --prune: exit {p.returncode}; records after: {records(root)}")
