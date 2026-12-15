#!/usr/bin/env python3
"""One binary, every layout, each spelling of the project directory:
report layouts where a spelling changes the outcome."""
import json, os, shutil, subprocess, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import layouts as L
BIN, WORK = sys.argv[1], sys.argv[2]
SEQ = [["apply", "--offline", "--json"], ["apply", "--check", "--offline", "--json"], ["list", "--json"],
       ["rollback", "--offline", "--yes", "--json"]]
SPELL = ["abs", "default", "dot", "named", "dotdot", "link", "slash", "env"]

def brief(p):
    try:
        d = json.loads(p.stdout)
        ev = sorted(f"{e.get('action')}{'/' + e['errorCode'] if e.get('errorCode') else ''}" for e in d.get("events", []))
        w = sorted(w.get("code") for w in d.get("warnings", [])) if isinstance(d.get("warnings"), list) else []
        err = (d.get("error") or {}).get("code") if isinstance(d.get("error"), dict) else None
        return (p.returncode, d.get("status"), tuple(ev), tuple(w), err)
    except Exception:
        return (p.returncode, "text", p.stdout[:80], p.stderr[:160])

def files(root):
    out = []
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for n in sorted(fn):
            p = os.path.join(dp, n); rel = os.path.relpath(p, root)
            if rel.startswith(".socket/apply.lock"): continue
            if os.path.isfile(p) and not os.path.islink(p):
                out.append((rel, hashlib.sha256(open(p, "rb").read()).hexdigest()[:10]))
    return tuple(out)

def one(layout, spelling):
    base = os.path.join(WORK, layout, spelling); shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.LAYOUTS[layout](root)
    env = {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
           "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home,
           "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    cwd, extra = root, []
    if spelling == "abs": cwd, extra = "/", ["--cwd", root]
    elif spelling == "dot": extra = ["--cwd", "."]
    elif spelling == "named": cwd, extra = base, ["--cwd", "proj"]
    elif spelling == "dotdot": cwd, extra = os.path.join(root, ".socket"), ["--cwd", ".."]
    elif spelling == "link":
        os.symlink("proj", os.path.join(base, "lnk")); cwd, extra = "/", ["--cwd", os.path.join(base, "lnk")]
    elif spelling == "slash": cwd, extra = "/", ["--cwd", root + "/"]
    elif spelling == "env": cwd = "/"; env["SOCKET_CWD"] = root
    res = []
    for args in SEQ:
        p = subprocess.run([BIN] + args + extra, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
        res.append((brief(p), files(root)))
    return res

names = sys.argv[3:] or list(L.LAYOUTS)
bad = 0
for layout in names:
    ref = one(layout, "abs")
    for sp in SPELL[1:]:
        got = one(layout, sp)
        for i, (a, b) in enumerate(zip(ref, got)):
            if a != b:
                bad += 1
                what = "outcome" if a[0] != b[0] else "files"
                print(f"DIFF {layout} [{sp}] `{' '.join(SEQ[i])}`: {what}\n   abs: {a[0]}\n   {sp}: {b[0]}")
                break
print(f"{len(names)} layouts x {len(SPELL)} spellings, {bad} differing")
