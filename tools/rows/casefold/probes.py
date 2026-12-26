#!/usr/bin/env python3
"""probes.py <work> <bench> <cli> <pm>...: which names does a hosted scan (dry, wet), `list`, `vex`
and the undo ask the filesystem for and not find? strace of each command on the bench fixture;
prints, per tool, the missing names (relative to the fixture) grouped by basename."""
import collections, os, re, shutil, signal, subprocess, sys, time
work, bench, cli = sys.argv[1:4]
allmiss = collections.defaultdict(set)
for pm in sys.argv[4:]:
    fx = f"{work}/pfx/{pm}"; shutil.rmtree(fx, ignore_errors=True); os.makedirs(fx)
    logp = f"{work}/pfx/{pm}.serve.log"; log = open(logp, "w")
    srv = subprocess.Popen([bench, "serve", f"{pm}/hosted", "--bin", cli, "--scale", os.environ.get("SCALE", "0.02"), "--work-dir", fx], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    line = None
    for _ in range(600):
        time.sleep(0.5); t = open(logp).read().strip().splitlines()
        if t and t[-1].startswith("env -i "): line = t[-1]; break
        if srv.poll() is not None: break
    if not line: print(f"== {pm}: serve failed"); continue
    toks = line.split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    proj = toks[toks.index("--cwd") + 1]; miss = collections.defaultdict(set)
    for n, args in enumerate([["scan", "--mode", "hosted", "--yes", "--json", "--dry-run"], ["scan", "--mode", "hosted", "--yes", "--json"], ["list", "--json"], ["vex", "--output", "vex.json"], ["apply", "--check", "--json"], ["rollback", "--json", "--yes"], ["scan", "--mode", "vendored", "--yes", "--json", "--dry-run"], ["scan", "--yes", "--json", "--dry-run"]]):
        tr = f"{work}/pfx/{pm}.{n}.trace"
        subprocess.run(["strace", "-f", "-qq", "-e", "trace=%file", "-o", tr, cli, *args, "--cwd", proj], env=env, capture_output=True)
        for l in open(tr, errors="replace"):
            if "ENOENT" not in l: continue
            for m in re.finditer(r'"([^"]+)"', l):
                p = m.group(1)
                if p.startswith(fx): miss[os.path.basename(p)].add(os.path.relpath(os.path.dirname(p), fx))
    os.killpg(srv.pid, signal.SIGTERM)
    names = sorted(miss)
    print(f"== {pm}: {len(names)} missing names")
    for b in names: allmiss[b].add(pm)
print("== all missing basenames (tools):")
for b in sorted(allmiss, key=str.lower): print(f"  {b}  [{','.join(sorted(allmiss[b]))}]")
