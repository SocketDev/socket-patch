#!/usr/bin/env python3
"""ovlfold.py <work> <mount> <bench> <cli> <pm>...: cifold.py (../casefold) with a SEAL command run after
the copies are made (and with SEAL_EACH after every step): the same hosted project on a plain directory
and on an overlay mount whose copy is a lower layer.
For each tool: `socket-patch-bench serve <pm>/hosted` builds the fixture and serves its patch API;
the fixture (project, home, caches) is copied to <work>/cs/<pm> and <ci-mount>/<pm>; each step runs
on both with the fixture's environment (its paths moved to the copy) and the two results are
compared: exit code, stdout, stderr and a digest of every file (the copy's root, ports and
timestamps replaced; JSON events sorted). SCALE (0.02), STEPS (a comma list) and EXTRA (shell-style
a python statement run on each copy before the first step, with `proj`, `root`, `pm`) are optional."""
import hashlib, json, os, re, shutil, signal, subprocess, sys, time
work, mnt, bench, cli = sys.argv[1:5]; pms = sys.argv[5:]
scale = os.environ.get("SCALE", "0.02")
STEPS = [("scan-dry", ["scan", "--mode", "hosted", "--yes", "--json", "--dry-run"]),
         ("scan", ["scan", "--mode", "hosted", "--yes", "--json"]),
         ("scan-again", ["scan", "--mode", "hosted", "--yes", "--json"]),
         ("list", ["list", "--json"]),
         ("vex", ["vex", "--output", "vex.json"]),
         ("check", ["apply", "--check", "--json"]),
         ("rollback-dry", ["rollback", "--json", "--yes", "--dry-run"]),
         ("rollback", ["rollback", "--json", "--yes"])]
only = os.environ.get("STEPS")
if only: STEPS = [s for s in STEPS if s[0] in only.split(",")]
TS = re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)"); PORT = re.compile(r"(127\.0\.0\.1|localhost):\d+")
def norm_text(s, root):
    s = s.replace(root, "<FX>"); s = TS.sub("<ts>", s); s = PORT.sub(r"\1:<port>", s)
    s = re.sub(r"urn:uuid:[0-9a-f-]+", "<urn>", s); s = re.sub(r'"durationMs": ?\d+', '"durationMs":0', s)
    return s
def norm_out(s, root):
    s = norm_text(s, root)
    try:
        d = json.loads(s)
        if isinstance(d.get("events"), list): d["events"] = sorted(d["events"], key=lambda e: json.dumps(e, sort_keys=True))
        return json.dumps(d, sort_keys=True, indent=1)
    except Exception: return s
def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            if os.path.islink(p): out[rel] = "link:" + os.readlink(p).replace(root, "<FX>"); continue
            try: b = open(p, "rb").read()
            except OSError as e: out[rel] = "unreadable"; continue
            b = b.replace(root.encode(), b"<FX>"); b = re.sub(rb"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", b"<ts>", b)
            b = re.sub(rb"(127\.0\.0\.1|localhost):\d+", rb"\1:<port>", b); b = re.sub(rb"urn:uuid:[0-9a-f-]+", b"<urn>", b)
            out[rel] = hashlib.sha256(b).hexdigest()[:16]
    return out
for pm in pms:
    fx = f"{work}/fx/{pm}"; shutil.rmtree(fx, ignore_errors=True); os.makedirs(fx)
    log = open(f"{work}/fx/{pm}.serve.log", "w")
    srv = subprocess.Popen([bench, "serve", f"{pm}/hosted", "--bin", cli, "--scale", scale, "--work-dir", fx], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    line = None
    for _ in range(600):
        time.sleep(0.5); t = open(f"{work}/fx/{pm}.serve.log").read().strip().splitlines()
        if t and t[-1].startswith("env -i "): line = t[-1]; break
        if srv.poll() is not None: break
    if not line: print(f"== {pm}: serve failed: {open(f'{work}/fx/{pm}.serve.log').read()[-300:]}"); continue
    toks = line.split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    proj = toks[toks.index("--cwd") + 1]
    roots = {"cs": f"{work}/cs/{pm}", "ci": f"{mnt}/{pm}"}
    for k, r in roots.items():
        shutil.rmtree(r, ignore_errors=True); os.makedirs(os.path.dirname(r), exist_ok=True)
        subprocess.run(["cp", "-a", fx, r], capture_output=True)
        # absolute links into the fixture follow the copy
        for d, dirs, files in os.walk(r):
            for f in files + dirs:
                p = os.path.join(d, f)
                if os.path.islink(p) and os.readlink(p).startswith(fx):
                    t = os.readlink(p).replace(fx, r); os.unlink(p); os.symlink(t, p)
    extra = os.environ.get("EXTRA")
    if extra:
        for r in roots.values(): exec(extra, {"root": r, "proj": proj.replace(fx, r), "os": os, "shutil": shutil, "pm": pm})
    seal = os.environ.get("SEAL")
    if seal: subprocess.run(seal, shell=True, check=True)
    t0 = {k: tree(r) for k, r in roots.items()}
    print(f"== {pm}: {len(t0['cs'])} files; the copies {'agree' if t0['cs'] == t0['ci'] else 'DIFFER before any step: ' + str(sorted(k for k in set(t0['cs']) | set(t0['ci']) if t0['cs'].get(k) != t0['ci'].get(k))[:5])}", flush=True)
    for name, args in STEPS:
        res = {}
        for k, r in roots.items():
            e = {kk: vv.replace(fx, r) for kk, vv in env.items()}
            pr = proj.replace(fx, r)
            p = subprocess.run([cli, *[a if a != "vex.json" else pr + "/vex.json" for a in args], "--cwd", pr], env=e, capture_output=True, text=True, cwd=pr)
            res[k] = (p.returncode, norm_out(p.stdout, r), norm_text(p.stderr, r), tree(r))
            os.makedirs(f"{work}/out/{pm}", exist_ok=True)
            open(f"{work}/out/{pm}/{name}.{k}.out", "w").write(res[k][1]); open(f"{work}/out/{pm}/{name}.{k}.err", "w").write(res[k][2])
        if seal and os.environ.get("SEAL_EACH"): subprocess.run(seal, shell=True, check=True)
        a, b = res["cs"], res["ci"]; diffs = []
        if a[0] != b[0]: diffs.append(f"exit {a[0]} vs {b[0]}")
        if a[1] != b[1]: diffs.append("stdout")
        if a[2] != b[2]: diffs.append("stderr")
        if a[3] != b[3]: diffs.append("tree: " + ", ".join(sorted(k for k in set(a[3]) | set(b[3]) if a[3].get(k) != b[3].get(k))[:6]))
        try: s = json.loads(a[1]); info = f"status {s.get('status')} applied {s['summary'].get('applied')} rolledBack {s['summary'].get('rolledBack')} failed {s['summary'].get('failed')}"
        except Exception: info = ""
        print(f"  {name}: exit {a[0]} {info} | " + ("same" if not diffs else "DIFFERENT: " + "; ".join(diffs)), flush=True)
    os.killpg(srv.pid, signal.SIGTERM)
