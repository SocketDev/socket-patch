#!/usr/bin/env python3
"""policy_rows.py <pm>...: the socket.yml patch policy on a bench fixture, in hosted mode.
For each way of excluding the patched packages, a wet `scan --json` from the fresh project and
from the project a policy-free scan pinned; each row says whether the tree changed, the exit
code, and how the `policy` block reports the packages."""
import json, os, shutil, subprocess, sys, filecmp
S = os.environ["ROWS_HOME"]; HERE = os.path.dirname(os.path.abspath(__file__))
def sp(pm, proj, *args, env=""):
    e = dict(os.environ, EXTRA_ENV=env)
    r = subprocess.run([HERE + "/sp.sh", pm, proj, *args], capture_output=True, text=True, env=e)
    return r.returncode, r.stdout, r.stderr
def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            if rel in ("socket.yml",): continue
            if os.path.islink(p): out[rel] = "link:" + os.readlink(p)
            else:
                with open(p, "rb") as fh: out[rel] = fh.read()
    return out
def changed(a, b):
    ta, tb = tree(a), tree(b)
    return sorted(k for k in set(ta) | set(tb) if ta.get(k) != tb.get(k))
OTHER = {"npm": "pypi"}
for pm in sys.argv[1:]:
    fx = f"{S}/fx/{pm}/{pm}-hosted/work/project"
    out = f"{S}/runs/policy-{pm}"; shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
    rc, o, e = sp(pm, fx, "scan", "--dry-run", "--json")
    doc = json.loads(o); purls = [p["purl"] for p in doc["packages"]]
    eco = purls[0].split(":")[1].split("/")[0]
    other = "npm" if eco != "npm" else "pypi"
    H = out + "/hosted"; shutil.copytree(fx, H, symlinks=True)
    rc, o, e = sp(pm, H, "scan", "--json"); hd = json.loads(o)
    applied = [ev["purl"] for ev in hd["events"] if ev["action"] == "applied"]
    print(f"== {pm}: {len(purls)} patched package(s); the policy-free scan pinned {len(applied)}, rewrote {hd.get('redirect',{}).get('rewrittenFiles')}")
    yml = lambda body: "version: 2\npatches:\n" + body
    variants = [
        ("--min-severity critical", ["--min-severity", "critical"], None),
        ("SOCKET_MIN_SEVERITY=critical", [], ("env", "SOCKET_MIN_SEVERITY=critical")),
        ("minSeverity: critical", [], yml("  minSeverity: critical\n")),
        ("ignorePackages", [], yml("  ignorePackages:\n" + "".join(f'    - "{p}"\n' for p in purls))),
        ("enabled: false", [], yml("  enabled: false\n")),
        (f"ecosystems: [{other}]", [], yml(f"  ecosystems: [{other}]\n")),
        ("packages: [no-such]", [], yml('  packages: ["pkg:%s/no-such-package-zz"]\n' % eco)),
    ]
    n = 0
    for state, base in (("fresh", fx), ("pinned", H)):
        for label, flags, extra in variants:
            n += 1; d = f"{out}/p{n}"; shutil.copytree(base, d, symlinks=True)
            env = ""
            if isinstance(extra, tuple): env = extra[1]
            elif extra: open(d + "/socket.yml", "w").write(extra)
            ref = f"{out}/ref{n}"; shutil.copytree(d, ref, symlinks=True)
            rc, o, e = sp(pm, d, "scan", "--json", *flags, env=env)
            open(f"{out}/{n}.out", "w").write(o); open(f"{out}/{n}.err", "w").write(e)
            try: doc = json.loads(o)
            except Exception: print(f"  {state:6} {label:28} rc={rc} NOT JSON: {o[:100]!r} {e[:200]!r}"); continue
            pol = doc.get("policy") or {}
            ch = changed(ref, d)
            acts = {}
            for ev in doc.get("events", []): acts[ev["action"]] = acts.get(ev["action"], 0) + 1
            filt = [f.get("reason") for f in pol.get("filtered", [])]; ret = [f.get("reason") for f in pol.get("retained", [])]
            flag = ""
            if ch: flag = "  <-- TREE CHANGED: " + ", ".join(ch[:6])
            elif state == "pinned" and len(ret) != len(applied): flag = "  <-- not all retained"
            elif state == "fresh" and len(filt) != len(purls): flag = "  <-- not all filtered"
            print(f"  {state:6} {label:28} rc={rc} status={doc.get('status')} events={acts} filtered={len(filt)}{sorted(set(filt))} retained={len(ret)}{sorted(set(ret))} warn={[w.get('code') for w in doc.get('warnings', [])]}{flag}")
            shutil.rmtree(ref); shutil.rmtree(d)
