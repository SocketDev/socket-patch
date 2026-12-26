#!/usr/bin/env python3
"""tree_repeat.py <rows-home> <pm>...: does a hosted scan write the same bytes on every run?
N fresh copies of the bench fixture (N=5), `scan --mode hosted --yes --json` in each, then a digest of every
file the project holds (paths relative, the copy's own path replaced). Prints, per tool, the pins, how many
distinct trees and distinct stdouts the runs gave, and the files that differ. Then the same for a second scan
on each tree (does a rerun write?) and, where the undo needs no upstream registry, for `rollback --json`."""
import hashlib, json, os, re, shutil, subprocess, sys
home = sys.argv[1]; N = int(os.environ.get("N", "5"))
extra = dict(kv.split("=", 1) for kv in os.environ.get("EXTRA_ENV", "").split())
def env_of(pm):
    toks = open(f"{home}/fx/{pm}.serve.log").read().strip().splitlines()[-1].split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    env.update(extra); return env, toks[toks.index("--cwd") + 1]
def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files:
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            if os.path.islink(p): out[rel] = "link:" + os.readlink(p).replace(root, "<proj>"); continue
            b = open(p, "rb").read().replace(root.encode(), b"<proj>")
            b = re.sub(rb"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", b"<ts>", b)
            out[rel] = hashlib.sha256(b).hexdigest()
    return out
def norm(s, proj): return re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", "<ts>", s.replace(proj, "<proj>"))
for pm in sys.argv[2:]:
    env, fx = env_of(pm); w = f"{home}/t/{pm}"; shutil.rmtree(w, ignore_errors=True); os.makedirs(w)
    def step(name, args):
        trees, outs, codes = [], set(), set()
        for i in range(N):
            proj = f"{w}/c{i}"
            p = subprocess.run([f"{home}/sp-main", *args, "--cwd", proj], env=env, capture_output=True, text=True)
            trees.append(tree(proj)); outs.add(norm(p.stdout, proj)); codes.add(p.returncode); last = p.stdout
        distinct = {json.dumps(t, sort_keys=True) for t in trees}
        differ = sorted({k for t in trees for k in set(t) | set(trees[0]) if t.get(k) != trees[0].get(k)})
        try: d = json.loads(last); info = f"applied {d['summary'].get('applied')} rolledBack {d['summary'].get('rolledBack')} failed {d['summary'].get('failed')} files {len(d.get('redirect', {}).get('rewrittenFiles') or [])}"
        except Exception: info = "not json"
        print(f"  {name}: exit {sorted(codes)} {info} | {len(distinct)} distinct trees, {len(outs)} distinct stdouts" + (f" | differ: {differ[:6]}" if differ else ""))
        return trees
    for i in range(N): shutil.copytree(fx, f"{w}/c{i}", symlinks=True)
    print(f"== {pm}")
    t1 = step("scan", ["scan", "--mode", "hosted", "--yes", "--json"])
    t2 = step("scan again", ["scan", "--mode", "hosted", "--yes", "--json"])
    if t1 != t2: print("  NOTE: the second scan changed the tree")
    step("rollback", ["rollback", "--json"])
