#!/usr/bin/env python3
"""hosted_rows.py <rows-home> <pm>...: on a copy of each bench fixture (`socket-patch-bench serve <pm>/hosted`,
see ../bench/README.md), with the environment `serve` printed:
  scan1 (hosted, wet), scan2 (again), list, vex, rollback --dry-run, rollback, scan3 (after the undo),
  then N more of scan1 and of rollback, each on a fresh copy of the tree before it.
Prints per tool: exit codes; pinChanged of scan1, scan2, scan3; whether each envelope's summary equals
its events; and how many distinct stdouts the repeats gave (as printed, and with the events sorted).
EXTRA_ENV="K=V K=V" adds variables (a stand-in upstream registry for the undo)."""
import json, os, re, shutil, subprocess, sys, hashlib, collections
home = sys.argv[1]; N = int(os.environ.get("N", "5"))
extra = dict(kv.split("=", 1) for kv in os.environ.get("EXTRA_ENV", "").split())
COUNTED = ["discovered", "downloaded", "applied", "updated", "skipped", "failed", "removed", "verified", "rebuilt", "rolledBack"]
def env_of(pm):
    line = open(f"{home}/fx/{pm}.serve.log").read().strip().splitlines()[-1]
    toks = line.split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    env.update(extra); return env, toks[toks.index("--cwd") + 1]
def run(env, proj, *args):
    p = subprocess.run([f"{home}/sp-main", *args, "--cwd", proj], env=env, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr
def norm(s, proj):
    s = s.replace(proj, "<proj>")
    s = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", "<ts>", s)
    s = re.sub(r"urn:uuid:[0-9a-f-]+", "<urn>", s); s = re.sub(r'"@id": ?"[^"]+"', '"@id":"<id>"', s)
    return re.sub(r'"(elapsedMs|durationMs)": ?\d+', r'"\1":0', s)
def sorted_events(s):
    try: d = json.loads(s)
    except Exception: return s
    if isinstance(d.get("events"), list): d["events"] = sorted(d["events"], key=lambda e: json.dumps(e, sort_keys=True))
    return json.dumps(d, sort_keys=True)
def summary_check(s):
    try: d = json.loads(s)
    except Exception: return "not json"
    bad = []
    c = collections.Counter(e.get("action") for e in d.get("events", []) if e.get("purl"))
    for k in COUNTED:
        if d.get("summary", {}).get(k, 0) != c.get(k, 0): bad.append(f"{k}: summary {d['summary'].get(k)} events {c.get(k,0)}")
    if d.get("status") == "success" and c.get("failed"): bad.append("success with a failed event")
    if "gc" in d and d["summary"].get("bytesFreed") != d["gc"].get("bytesFreed"): bad.append("bytesFreed")
    return "; ".join(bad) or "ok"
def pins(s):
    try: d = json.loads(s)
    except Exception: return "not json"
    c = collections.Counter(str(e.get("details", {}).get("pinChanged", "absent")) for e in d.get("events", []) if e.get("action") in ("applied", "verified") and e.get("details", {}).get("mode") == "hosted")
    return dict(c), d.get("status"), d.get("redirect", {}).get("rewrittenFiles")
def order(s):
    try: d = json.loads(s)
    except Exception: return "not json"
    seq = [(e.get("purl") or "") for e in d.get("events", []) if e.get("purl")]
    return "purl order" if seq == sorted(seq) else "NOT in purl order"
for pm in sys.argv[2:]:
    env, fx = env_of(pm); w = f"{home}/h/{pm}"; shutil.rmtree(w, ignore_errors=True); os.makedirs(w)
    def copy(src, name):
        d = f"{w}/{name}"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(src, d, symlinks=True); return d
    p = copy(fx, "p"); out = {}
    steps = [("scan1", ["scan", "--mode", "hosted", "--yes", "--json"]), ("scan2", ["scan", "--mode", "hosted", "--yes", "--json"]),
             ("list", ["list", "--json"]), ("vex", ["vex", "--product", "pkg:generic/app@1.0.0"]),
             ("rb-dry", ["rollback", "--dry-run", "--json"]), ("rollback", ["rollback", "--json"]),
             ("scan3", ["scan", "--mode", "hosted", "--yes", "--json"])]
    print(f"== {pm}")
    for name, args in steps:
        if name == "rollback": pinned = copy(p, "pinned")
        code, so, se = run(env, p, *args); out[name] = so
        open(f"{w}/{name}.out", "w").write(so); open(f"{w}/{name}.err", "w").write(se)
        line = f"  {name}: exit {code}"
        if name.startswith("scan"): line += f" pins {pins(so)} events {order(so)}"
        if name != "vex": line += f" | summary {summary_check(so)}"
        if name in ("rollback", "rb-dry", "list"): line += f" | events {order(so)}"
        print(line)
    for name, src, args in [("scan1", fx, steps[0][1]), ("rollback", pinned, steps[5][1]), ("rb-dry", pinned, steps[4][1]), ("list", pinned, steps[2][1]), ("vex", pinned, steps[3][1])]:
        raw, srt, plain = set(), set(), set()
        for i in range(N):
            q = copy(src, "rep"); code, so, se = run(env, q, *args)
            raw.add(norm(so, q)); srt.add(sorted_events(norm(so, q)))
            if args[-1] == "--json":
                q = copy(src, "rep"); code, so, se = run(env, q, *args[:-1]); plain.add(norm(so + "\n--\n" + se, q))
        print(f"  repeat {name} x{N}: {len(raw)} distinct stdout, {len(srt)} with events sorted" + (f", {len(plain)} distinct plain outputs" if plain else ""))
