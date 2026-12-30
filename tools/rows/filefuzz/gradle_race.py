#!/usr/bin/env python3
"""gradle_race.py <fx dir> <cli> <work dir> [pinned]: drop a Gradle init script that ends inside
`apply from:` into the home N ms after a hosted scan starts, for N = 0, 2, ... 120.
Prints, per N: the exit status, the envelope's status, the thread that panicked (if any).
Uses its own copy of the fixture's home, so nothing else is disturbed."""
import json, os, re, shutil, subprocess, sys, threading, time
fx, cli, work = sys.argv[1:4]
pinned = len(sys.argv) > 4
line = open(os.path.join(fx, "gradle.serve.log")).read().strip().splitlines()[-1]
toks = line.split(" "); env = {}; i = 2
while "=" in toks[i] and not toks[i].startswith("/"):
    k, _, v = toks[i].partition("="); env[k] = v; i += 1
base = os.path.join(fx, "gradle", "gradle-hosted")
home = os.path.join(work, "home"); proj = os.path.join(work, "p")
shutil.rmtree(home, ignore_errors=True); shutil.copytree(os.path.join(base, "pristine", "home"), home, symlinks=True)
for k, v in list(env.items()):
    env[k] = v.replace(os.path.join(base, "work", "home"), home)
env["RUST_BACKTRACE"] = os.environ.get("BT", "0")
init = os.path.join(home, ".gradle", "init.d", "corp.gradle")
os.makedirs(os.path.dirname(init), exist_ok=True)
seen = {}
for n in [int(x) for x in os.environ.get("NS", "").split(",") if x] or range(0, 122, 2):
    shutil.rmtree(proj, ignore_errors=True); shutil.copytree(os.path.join(base, "pristine", "project"), proj, symlinks=True)
    if os.path.exists(init): os.remove(init)
    if pinned:
        subprocess.run([cli, "scan", "--json", "--cwd", proj], env=env, capture_output=True, cwd=proj)
    def drop():
        time.sleep(n / 1000.0)
        open(init, "w").write("apply from:\n")
    t = threading.Thread(target=drop); t.start()
    p = subprocess.run([cli, "scan", "--json", "--cwd", proj], env=env, capture_output=True, cwd=proj)
    t.join()
    err = p.stderr.decode("utf-8", "replace")
    m = re.search(r"thread '([^']+)'[^\n]*panicked at ([^\n]*)", err)
    try:
        d = json.loads(p.stdout); st = d.get("status"); summ = {k: v for k, v in d["summary"].items() if v}
        codes = sorted({w["code"] for w in d.get("warnings", [])})
    except Exception:
        st, summ, codes = None, None, None
    key = (p.returncode, st, m.group(1) if m else None)
    if key not in seen:
        seen[key] = (n, err, p.stdout)
    print(f"{n:4d} ms: exit {p.returncode} status {st} summary {summ} codes {codes} panic {m.group(1) + ' @ ' + m.group(2) if m else None}", flush=True)
for key, (n, err, out) in seen.items():
    if key[2] and key[0] == 0:
        open(os.path.join(work, "swallowed.err"), "w").write(err); open(os.path.join(work, "swallowed.json"), "wb").write(out)
        print("kept the first exit-0 run with a panic: N =", n)
