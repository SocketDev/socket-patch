#!/usr/bin/env python3
"""peak.py <bench> <cli> <work> <pm>...: the most threads and the peak resident memory a hosted
scan of the bench's full-size fixture holds (/proc/<pid>/status, sampled every 2 ms)."""
import os, subprocess, sys, time, signal, shutil
bench, cli, work = sys.argv[1:4]
for pm in sys.argv[4:]:
    fx = f"{work}/{pm}"; shutil.rmtree(fx, ignore_errors=True); os.makedirs(fx)
    log = open(f"{work}/{pm}.serve.log", "w")
    srv = subprocess.Popen([bench, "serve", f"{pm}/hosted", "--bin", cli, "--scale", os.environ.get("SCALE", "1"), "--work-dir", fx], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    line = None
    for _ in range(1200):
        time.sleep(0.5); t = open(f"{work}/{pm}.serve.log").read().strip().splitlines()
        if t and t[-1].startswith("env -i "): line = t[-1]; break
        if srv.poll() is not None: break
    if not line: print(pm, "serve failed"); continue
    toks = line.split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    proj = toks[toks.index("--cwd") + 1]
    for args in (["scan", "--mode", "hosted", "--yes", "--json"], ["vex", "--output", proj + "/vex.json"], ["rollback", "--json", "--yes"]):
        p = subprocess.Popen([cli, *args, "--cwd", proj], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=proj)
        peak = rss = 0
        while p.poll() is None:
            try:
                for l in open(f"/proc/{p.pid}/status"):
                    if l.startswith("Threads:"): peak = max(peak, int(l.split()[1]))
                    elif l.startswith("VmHWM:"): rss = max(rss, int(l.split()[1]))
            except OSError: pass
            time.sleep(0.002)
        print(f"{pm:13} {args[0]:9} exit {p.returncode}  peak threads {peak}  peak RSS {rss // 1024} MiB", flush=True)
    os.killpg(srv.pid, signal.SIGTERM)
