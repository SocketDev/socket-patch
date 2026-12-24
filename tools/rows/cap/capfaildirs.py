#!/usr/bin/env python3
"""capfaildirs.py <cli> <base project> <work dir> <proxy port> <upstream port> <rules file>
Two project directories in one checkout, a bare capped scan from the root
(cap 1) while the lookup of the top-ranked package fails. LAYOUT:
  root-fails (default)  the root holds all three packages, svc/ the two
                        lower-ranked ones: the failed package is the root's
  svc-fails             the root holds the two lower-ranked ones, svc/ all three
FAIL is `bypkg` (default) or `batch` (with --batch-size 1). Per mode
(hosted, vendored): the run with the failure in place, then with it lifted."""
import json, os, shutil, subprocess, sys
BIN, BASE, WORK, PORT, UP, RULES = sys.argv[1:7]
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1", CI="1")
LAYOUT = os.environ.get("LAYOUT", "root-fails"); FAIL = os.environ.get("FAIL", "bypkg"); TOP = "is-number"
LOW = ["left-pad", "has-flag"]
def pinned(d):
    lock = json.load(open(os.path.join(d, "package-lock.json")))
    return ",".join(sorted(k.split("/")[-1] for k, v in lock.get("packages", {}).items()
                  if k.startswith("node_modules/") and "registry.npmjs.org" not in (v.get("resolved") or ""))) or "-"
def trim(d):
    pj = json.load(open(os.path.join(d, "package.json"))); pj["dependencies"] = {k: v for k, v in pj["dependencies"].items() if k in LOW}
    json.dump(pj, open(os.path.join(d, "package.json"), "w"))
    subprocess.run(["npm", "install", "--no-audit", "--no-fund", "--silent"], cwd=d, env=ENV, capture_output=True)
for mode in os.environ.get("MODES", "hosted vendored").split():
    d = os.path.join(WORK, f"faildirs-{LAYOUT}-{FAIL}-{mode}")
    shutil.rmtree(d, ignore_errors=True); shutil.copytree(BASE, d, symlinks=True)
    svc = os.path.join(d, "svc"); os.makedirs(svc)
    for f in ("package.json", "package-lock.json"): shutil.copy(os.path.join(BASE, f), svc)
    shutil.copytree(os.path.join(BASE, "node_modules"), os.path.join(svc, "node_modules"), symlinks=True)
    trim(svc if LAYOUT == "root-fails" else d)
    subprocess.run(["git", "add", "-A"], cwd=d); subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "svc"], cwd=d)
    cmd = [BIN, "scan", "--mode", mode, "--max-new-patches", "1", "--yes", "--cwd", d, "--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "tok",
           "--org", "o", "--patch-server-url", f"http://127.0.0.1:{UP}"] + (["--batch-size", "1"] if FAIL == "batch" else [])
    print(f"== {mode}, {LAYOUT}, the {FAIL} lookup of {TOP} fails, cap 1")
    for i, rule in enumerate([f"{FAIL} {TOP}", ""]):
        open(RULES, "w").write(rule + "\n" if rule else "")
        r = subprocess.run(cmd, env=ENV, capture_output=True, text=True)
        open(d + f".run{i+1}.out", "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
        print(f"   {'failing' if rule else 'lifted '}: exit {r.returncode}: root {pinned(d)} | svc {pinned(svc)}")
        for l in (r.stdout + r.stderr).splitlines():
            if any(w in l for w in ("Rollout", "lookup failed", "could not fetch", "API batch", "Error")): print(f"          {l.strip()[:260]}")
open(RULES, "w").write("")
