#!/usr/bin/env python3
"""sibling_pins.py <rows-home> <pm>...: `details.pinChanged` when a scan adds pins beside one already in the lock.
Scan A: `scan --mode hosted --yes --json --max-new-patches 1` on a fresh copy of the bench fixture (one pin).
Scan B: the same without the cap (the rest). Scan C: a dry run of B from the tree A left. The contract: a pin
already recorded reports false ("changes to a sibling package in the same lockfile do not count"), a new one true."""
import json, os, shutil, subprocess, sys
home = sys.argv[1]
def env_of(pm):
    toks = open(f"{home}/fx/{pm}.serve.log").read().strip().splitlines()[-1].split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    return env, toks[toks.index("--cwd") + 1]
def scan(env, proj, *more):
    p = subprocess.run([f"{home}/sp-main", "scan", "--mode", "hosted", "--yes", "--json", *more, "--cwd", proj], env=env, capture_output=True, text=True)
    try: d = json.loads(p.stdout)
    except Exception: return p.returncode, {}, p.stdout[:200] + p.stderr[:200]
    return p.returncode, {e["purl"]: e.get("details", {}).get("pinChanged", "absent") for e in d["events"] if e.get("action") in ("applied", "verified") and e.get("details", {}).get("mode") == "hosted"}, d.get("redirect", {}).get("rewrittenFiles")
for pm in sys.argv[2:]:
    env, fx = env_of(pm); w = f"{home}/sib/{pm}"; shutil.rmtree(w, ignore_errors=True); shutil.copytree(fx, w, symlinks=True)
    ca, a, fa = scan(env, w, "--max-new-patches", "1")
    d = w + ".dry"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(w, d, symlinks=True)
    cc, c, fc = scan(env, d, "--dry-run")
    cb, b, fb = scan(env, w)
    first = set(a)
    verdict = "ok" if a and all(v is True for v in a.values()) and all((b[p] is False) == (p in first) and b[p] in (True, False) for p in b) and len(b) > len(a) and b == c else "LOOK"
    print(f"{pm}: {verdict}\n  A exit {ca} {a} {fa}\n  B exit {cb} {b} {fb}\n  C (dry run of B) exit {cc} {c}")
