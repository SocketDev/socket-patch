#!/usr/bin/env python3
"""Rows: what SOCKET_PATCH_VERSION means to scripts/install.sh and to
`socket-patch --update`, the two readers of that one variable."""
import json, os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import relsrv

BIN, INSTALL_SH = sys.argv[1], sys.argv[2]
payload = open(BIN, "rb").read()
CUR = subprocess.run([BIN, "--version"], capture_output=True, text=True).stdout.split()[1]
rel = relsrv.Release(CUR, payload)   # the "latest" release is the running version
base = relsrv.serve(rel)

def clean_env(home):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SOCKET_") and k not in ("VITEST", "DO_NOT_TRACK", "CI", "GITHUB_ACTIONS")
           and k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env.update({"HOME": home, "NO_PROXY": "127.0.0.1", "SOCKET_NO_CONFIG": "1", "SOCKET_TELEMETRY_DISABLED": "1"})
    return env

def installer(value):
    home = tempfile.mkdtemp(prefix="pinrow-")
    env = clean_env(home)
    env.update({"SOCKET_PATCH_BASE_URL": base + "/SocketDev/socket-patch/releases",
                "SOCKET_PATCH_INSTALL_DIR": os.path.join(home, "bin")})
    if value is not None: env["SOCKET_PATCH_VERSION"] = value
    rel.hits.clear()
    p = subprocess.run(["sh", INSTALL_SH], env=env, capture_output=True, text=True, timeout=300)
    ok = os.path.exists(os.path.join(home, "bin", "socket-patch"))
    asked = sorted({h[0].replace("/SocketDev/socket-patch/releases", "") for h in rel.hits})
    shutil.rmtree(home, ignore_errors=True)
    return p.returncode, ok, asked, (p.stderr.strip().splitlines() or [""])[-1][:80]

def updater(value, extra=()):
    home = tempfile.mkdtemp(prefix="pinrow-")
    os.makedirs(os.path.join(home, "bin")); os.makedirs(os.path.join(home, "state"))
    exe = os.path.join(home, "bin", "socket-patch"); shutil.copy2(BIN, exe)
    env = clean_env(home)
    env.update({"SOCKET_UPDATE_BASE_URL": base, "SOCKET_UPDATE_STATE_DIR": os.path.join(home, "state")})
    if value is not None: env["SOCKET_PATCH_VERSION"] = value
    rel.hits.clear()
    p = subprocess.run([exe, "--update", "--dry-run", "--json", *extra], env=env, capture_output=True, text=True,
                       timeout=300, cwd=home)
    asked = sorted({h[0].replace("/SocketDev/socket-patch/releases", "") for h in rel.hits})
    try:
        doc = json.loads(p.stdout); ev = (doc.get("events") or [{}])[0]
        said = f"{ev.get('action')} latest={ev.get('details', {}).get('latest')}" if ev else json.dumps(doc.get("error"))[:90]
    except Exception:
        said = (p.stderr.strip().splitlines() or [""])[0][:110]
    shutil.rmtree(home, ignore_errors=True)
    return p.returncode, asked, said

print(f"release served: v{CUR}\n")
print(f"{'SOCKET_PATCH_VERSION':24} | install.sh                                   | socket-patch --update --dry-run --json")
for value in [None, "", "latest", CUR, "v" + CUR, "LATEST", "9.9.9", "5.2"]:
    ic, ok, iasked, ilast = installer(value)
    uc, uasked, usaid = updater(value)
    shown = "(unset)" if value is None else repr(value)
    print(f"{shown:24} | exit {ic} installed={ok!s:5} {iasked} {'' if ok else ilast}")
    print(f"{'':24} |   --update: exit {uc} {uasked} {usaid}")
