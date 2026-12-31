#!/usr/bin/env python3
"""clock.py <work> <bench> <cli> <pm>...: a hosted bench project through the same commands under
the machine's clock and under a wrong one (libfaketime: `apt-get install faketime`). Copies per tool:
  ctl      every step as started (the control)
  past     the process and every tool it starts read a clock ten years behind (faketime -f -10y)
  future   ten years ahead (+10y)
  y2040    past the 32-bit limit (an absolute start, 2040-06-01)
  epoch    before 1970 (an absolute start, 1969-06-01)
NO_FAKE_STAT=1 keeps the files' own times real, so to the process every file it finds is ten
years in the future or ten years old: a clock that was changed, a restored cache, a file server
on another clock. DONT_FAKE_MONOTONIC=1 keeps timeouts honest. After each step a copy is compared
with `ctl`: exit code, the JSON status, summary and codes, and a digest of every file (RFC 3339
timestamps are normalized first, so a document's own date never counts as a difference; the
`vex.json` each copy writes is kept under <work>/<copy>/ for its timestamp). COPIES picks the
copies, SCALE the bench's scale (default 0.1). Adapted from onecpu/onecpu.py."""

import hashlib, json, os, re, shutil, signal, subprocess, sys, time
work, bench, cli = sys.argv[1:4]; pms = sys.argv[4:]
scale = os.environ.get("SCALE", "0.1"); HOGS = int(os.environ.get("HOGS", "8"))
LIMIT = int(os.environ.get("STEP_TIMEOUT", "900"))
COPIES = os.environ.get("COPIES", "ctl,past,future,y2040,epoch").split(",")
FAKE = {"past": ["-f", "-10y"], "future": ["-f", "+10y"], "y2040": ["2040-06-01 12:00:00"], "epoch": ["1969-06-01 12:00:00"]}
STEPS = [("scan-dry", ["scan", "--mode", "hosted", "--yes", "--json", "--dry-run"]),
         ("scan", ["scan", "--mode", "hosted", "--yes", "--json"]),
         ("scan-again", ["scan", "--mode", "hosted", "--yes", "--json"]),
         ("list", ["list", "--json"]),
         ("vex", ["vex", "--output", "vex.json"]),
         ("check", ["apply", "--check", "--json"]),
         ("rollback-dry", ["rollback", "--json", "--yes", "--dry-run"]),
         ("rollback", ["rollback", "--json", "--yes"])]
TS = re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)"); PORT = re.compile(r"(127\.0\.0\.1|localhost):\d+")
def norm_text(s, root):
    s = s.replace(root, "<FX>"); s = TS.sub("<ts>", s); s = PORT.sub(r"\1:<port>", s)
    s = re.sub(r"urn:uuid:[0-9a-f-]+", "<urn>", s); s = re.sub(r'"durationMs": ?\d+', '"durationMs":0', s)
    return s
def codes(o, acc):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("code", "status", "type", "action", "reason") and isinstance(v, str): acc.append(f"{k}={v}")
            codes(v, acc)
    elif isinstance(o, list):
        for v in o: codes(v, acc)
def shape(stdout):
    try: d = json.loads(stdout)
    except Exception: return ("not json", len(stdout.splitlines()))
    acc = []; codes(d, acc)
    return (d.get("status"), json.dumps(d.get("summary"), sort_keys=True), tuple(sorted(acc)))
def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            if rel.startswith("tmp/"): continue
            if os.path.islink(p): out[rel] = "link:" + os.readlink(p).replace(root, "<FX>"); continue
            try: b = open(p, "rb").read()
            except OSError: out[rel] = "unreadable"; continue
            b = b.replace(root.encode(), b"<FX>")
            b = re.sub(rb"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", b"<ts>", b)
            b = re.sub(rb"(127\.0\.0\.1|localhost):\d+", rb"\1:<port>", b); b = re.sub(rb"urn:uuid:[0-9a-f-]+", b"<urn>", b)
            out[rel] = hashlib.sha256(b).hexdigest()[:16]
    return out
def run(kind, args, env, pr):
    pre = [] if kind == "ctl" else ["faketime", *FAKE[kind]]
    if kind != "ctl": env = dict(env, NO_FAKE_STAT="1", DONT_FAKE_MONOTONIC="1")
    t0 = time.time()
    try:
        p = subprocess.run(pre + [cli, *args, "--cwd", pr], env=env, capture_output=True, text=True, cwd=pr, timeout=LIMIT)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = "TIMEOUT", "", ""
    return rc, out, err, time.time() - t0
for pm in pms:
    fx = f"{work}/fx/{pm}"; shutil.rmtree(fx, ignore_errors=True); os.makedirs(fx)
    log = open(f"{work}/fx/{pm}.serve.log", "w")
    srv = subprocess.Popen([bench, "serve", f"{pm}/hosted", "--bin", cli, "--scale", scale, "--work-dir", fx], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    line = None
    for _ in range(1200):
        time.sleep(0.5); t = open(f"{work}/fx/{pm}.serve.log").read().strip().splitlines()
        if t and t[-1].startswith("env -i "): line = t[-1]; break
        if srv.poll() is not None: break
    if not line: print(f"== {pm}: serve failed: {open(f'{work}/fx/{pm}.serve.log').read()[-300:]}", flush=True); continue
    toks = line.split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    proj = toks[toks.index("--cwd") + 1]
    roots = {k: f"{work}/{k}/{pm}" for k in COPIES}
    for k, r in roots.items():
        shutil.rmtree(r, ignore_errors=True); os.makedirs(os.path.dirname(r), exist_ok=True)
        subprocess.run(["cp", "-a", fx, r], capture_output=True)
        for d, dirs, files in os.walk(r):
            for f in files + dirs:
                p = os.path.join(d, f)
                if os.path.islink(p) and os.readlink(p).startswith(fx):
                    t = os.readlink(p).replace(fx, r); os.unlink(p); os.symlink(t, p)
    print(f"== {pm}", flush=True)
    for name, args in STEPS:
        res = {}
        for k, r in roots.items():
            e = {kk: vv.replace(fx, r) for kk, vv in env.items()}
            pr = proj.replace(fx, r)
            rc, out, err, took = run(k, [a if a != "vex.json" else pr + "/vex.json" for a in args], e, pr)
            out = norm_text(out, r); err = norm_text(err, r)
            res[k] = (rc, shape(out), tree(r), "panicked" in err or "overflowed" in err, took)
            os.makedirs(f"{work}/out/{pm}", exist_ok=True)
            open(f"{work}/out/{pm}/{name}.{k}.out", "w").write(out); open(f"{work}/out/{pm}/{name}.{k}.err", "w").write(err)
        a = res["ctl"]; cells = []
        for k in [k for k in COPIES if k != "ctl"]:
            b = res[k]; diffs = []
            if b[3]: diffs.append("PANIC")
            if a[0] != b[0]: diffs.append(f"exit {b[0]}")
            if a[1] != b[1]: diffs.append("json")
            if a[2] != b[2]: diffs.append("tree: " + ", ".join(sorted(x for x in set(a[2]) | set(b[2]) if a[2].get(x) != b[2].get(x))[:5]))
            cells.append(f"{k} ({b[4]:.1f}s): " + ("same" if not diffs else "DIFFERENT (" + "; ".join(diffs) + ")"))
        print(f"  {name}: ctl exit {a[0]} {a[1][0]} ({a[4]:.1f}s) | " + " | ".join(cells), flush=True)
    os.killpg(srv.pid, signal.SIGTERM)
