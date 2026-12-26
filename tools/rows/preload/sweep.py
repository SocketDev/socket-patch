#!/usr/bin/env python3
"""sweep.py <label> <base tree> <subdir> -- <cli args...>
Runs the command once plain (with the sync log) on a copy of <base tree>, then once per sync
call with that call failing (SYNC_ERRNO, default EIO). Per row: exit, error code, and whether
the tree is the one before the run (CLEAN), the plain run's (DONE), or another (HALF).
`LIES` marks exit 0 with a failed sync of a regular file."""
import hashlib, json, os, shutil, subprocess, sys
label, base, sub = sys.argv[1:4]; args = sys.argv[5:]
HERE = os.path.dirname(os.path.abspath(__file__)); CLI = os.environ.get("CLI", "/home/user/socket-patch/target/debug/socket-patch")
SKIP = {".git"}
def digest(root):
    h = hashlib.sha256(); out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP)
        rel = os.path.relpath(d, root)
        out[rel + "/"] = "dir"
        for f in sorted(files):
            p = os.path.join(d, f); r = os.path.join(rel, f)
            if os.path.islink(p): out[r] = "link:" + os.readlink(p)
            else: out[r] = "%o:%s" % (os.stat(p).st_mode & 0o7777, hashlib.sha256(open(p, "rb").read()).hexdigest()[:16])
    return out
def norm(d):
    # stage, lock and backup names carry a fresh id per run
    import re
    return {re.sub(r"(\.socket-(stage|orig)-.*?-)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", r"\1<id>", k): v for k, v in d.items()}
def run(tree, env_extra):
    env = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", NO_PROXY="127.0.0.1,localhost",
               LD_PRELOAD=os.path.join(HERE, "syncfail.so"), **env_extra)
    p = subprocess.run([CLI] + args, cwd=os.path.join(tree, sub), env=env, capture_output=True, text=True)
    return p
def fresh(name):
    t = os.path.join(HERE, "run", label, name); shutil.rmtree(t, ignore_errors=True)
    shutil.copytree(base, t, symlinks=True); return t
before = norm(digest(base))
log = os.path.join(HERE, "run", label + ".log"); os.makedirs(os.path.dirname(log), exist_ok=True)
if os.path.exists(log): os.remove(log)
t = fresh("plain"); p = run(t, {"SYNC_LOG": log}); after = norm(digest(t))
calls = [l.split(None, 3) for l in open(log)] if os.path.exists(log) else []
print(f"== {label}: `{' '.join(args)}` plain exit={p.returncode}, {len(calls)} sync calls ({sum(c[1]=='f' for c in calls)} files, {sum(c[1]=='d' for c in calls)} directories)")
errno = os.environ.get("SYNC_ERRNO", "5")
for i, c in enumerate(calls, 1):
    t = fresh("n%d" % i); p = run(t, {"SYNC_FAIL_NTH": str(i), "SYNC_ERRNO": errno}); got = norm(digest(t))
    state = "CLEAN" if got == before else "DONE" if got == after else "HALF"
    code = ""
    try:
        j = json.loads(p.stdout)
        codes = [e.get("errorCode") or e.get("action") for e in j.get("events", []) if e.get("action") == "failed"]
        code = (j.get("error") or {}).get("code") or ",".join(sorted(set(x for x in codes if x))) or j.get("status", "")
        warn = ",".join(sorted(set(w.get("code", "") for w in j.get("warnings", []))))
        if warn: code += " warnings=" + warn
    except Exception:
        code = (p.stderr.strip().splitlines() or p.stdout.strip().splitlines() or [""])[0][:160]
    verdict = state
    if p.returncode == 0 and c[1] == "f": verdict = "LIES(" + state + ")"
    if p.returncode == 0 and c[1] == "d": verdict = "ok-ignored(" + state + ")"
    path = c[3].strip().replace(os.path.join(HERE, "run", label, "plain") + "/", "") if len(c) > 3 else ""
    import re; path = re.sub(r"(\.socket-(stage|orig)-.*?-)[0-9a-f]{8}-[0-9a-f-]{27}", r"\1<id>", path)
    chk = ""
    if os.environ.get("READER"):
        q = subprocess.run([CLI] + os.environ["READER"].split(), cwd=os.path.join(t, sub), env=dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1"), capture_output=True, text=True)
        chk = " reader=%d" % q.returncode
    print(f"  #{i:<2} {c[1]} {path[:62]:<62} exit={p.returncode} {verdict:<18} {code[:110]}{chk}")
    if state == "HALF":
        diff = sorted(k for k in set(got) | set(before) if got.get(k) != before.get(k))
        print("       differs from before in:", ", ".join(diff[:8]))
        diff = sorted(k for k in set(got) | set(after) if got.get(k) != after.get(k))
        print("       differs from the plain run in:", ", ".join(diff[:8]))
