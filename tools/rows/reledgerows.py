#!/usr/bin/env python3
"""Rows: self-update's contract claims at the edges, on a copy of the built
binary and a local release host."""
import hashlib, json, os, shutil, stat, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import relsrv

BIN = sys.argv[1]
payload = open(BIN, "rb").read()
CUR = subprocess.run([BIN, "--version"], capture_output=True, text=True).stdout.split()[1]
NEW = "99.0.0"

def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()

def setup(mode=0o755, link=False):
    home = tempfile.mkdtemp(prefix="edgerow-")
    for d in ("real", "bin", "state", "work"): os.makedirs(os.path.join(home, d))
    exe = os.path.join(home, "real" if link else "bin", "socket-patch"); shutil.copy2(BIN, exe); os.chmod(exe, mode)
    run_as = exe
    if link:
        run_as = os.path.join(home, "bin", "socket-patch"); os.symlink(exe, run_as)
    return home, exe, run_as

def env_for(home, base, extra=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SOCKET_") and k not in ("VITEST", "DO_NOT_TRACK", "CI", "GITHUB_ACTIONS")
           and k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env.update({"HOME": home, "NO_PROXY": "127.0.0.1", "SOCKET_NO_CONFIG": "1", "SOCKET_TELEMETRY_DISABLED": "1",
                "SOCKET_UPDATE_BASE_URL": base, "SOCKET_UPDATE_STATE_DIR": os.path.join(home, "state"),
                "SOCKET_API_TOKEN": "canary-token"})
    env.update(extra or {})
    return env

def state_of(home, exe):
    d = os.path.dirname(exe)
    st = os.stat(exe)
    return {"sha": sha(exe)[:12], "ino": st.st_ino, "mode": oct(stat.S_IMODE(st.st_mode)),
            "dir": sorted(os.listdir(d)), "state": sorted(os.listdir(os.path.join(home, "state")))}

def row(label, rel, argv, mode=0o755, link=False, extra=None, expect=None):
    base = relsrv.serve(rel)
    home, exe, run_as = setup(mode, link)
    before = state_of(home, exe)
    p = subprocess.run([run_as, *argv], env=env_for(home, base, extra), capture_output=True, text=True,
                       timeout=300, cwd=os.path.join(home, "work"), stdin=subprocess.DEVNULL)
    after = state_of(home, exe)
    auth = [h for h in rel.hits if h[1]]
    paths = [h[0].replace("/SocketDev/socket-patch/releases", "") for h in rel.hits]
    print(f"## {label}\n   argv {argv}  exit {p.returncode}")
    print(f"   requests {paths}  with-authorization {len(auth)}")
    print(f"   binary: sha {before['sha']} -> {after['sha']}  inode changed {before['ino'] != after['ino']}  mode {before['mode']} -> {after['mode']}")
    print(f"   install dir {after['dir']}  state dir {before['state']} -> {after['state']}  workdir {os.listdir(os.path.join(home, 'work'))}")
    if link: print(f"   symlink kept {os.path.islink(run_as)} -> {os.readlink(run_as) if os.path.islink(run_as) else None}")
    out = p.stdout.strip(); err = p.stderr.strip()
    print(f"   stdout: {out[:300]!r}\n   stderr: {err[:300]!r}\n")
    shutil.rmtree(home, ignore_errors=True)
    return p, before, after

good = lambda **kw: relsrv.Release(NEW, payload, **kw)
script = lambda body: relsrv.Release(NEW, body.encode())

row("happy path, 0555 binary, --yes", good(), ["--update", "--yes"], mode=0o555)
row("happy path through a symlink", good(), ["--update", "--yes"], link=True)
row("--silent --yes", good(), ["--update", "--yes", "--silent"])
row("--json", good(), ["--update", "--json"])
row("--dry-run (no pin)", good(), ["--update", "--dry-run"])
row("no --yes, stdin not a terminal", good(), ["--update"])
row("checksum mismatch", good(bad_sum=True), ["--update", "--yes"])
row("staged binary exits 1", script("#!/bin/sh\nexit 1\n"), ["--update", "--yes"])
row("staged binary is not socket-patch", script("#!/bin/sh\necho other 99.0.0\n"), ["--update", "--yes"])
row("staged binary is garbage bytes", script("\x00\x01garbage"), ["--update", "--yes"])
row("archive has no socket-patch member", relsrv.Release(NEW, payload, member="bin/socket-patch"), ["--update", "--yes"])
row("--offline", good(), ["--update", "--yes", "--offline"])
row("SOCKET_OFFLINE=yes", good(), ["--update", "--yes"], extra={"SOCKET_OFFLINE": "yes"})
row("latest older than running: no downgrade", relsrv.Release("0.0.1", payload), ["--update", "--yes"])
row("pin below running: downgrade", relsrv.Release("0.0.1", payload), ["--update", "0.0.1", "--yes"])
row("setuid binary", good(), ["--update", "--yes"], mode=0o4755)
