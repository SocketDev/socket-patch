#!/usr/bin/env python3
"""capdirs.py <cli> <base project> <work dir> <api port>
One checkout, two project directories (the root and svc/, the same three
packages), a bare capped scan from the root, three times, per mode and form."""
import json, os, shutil, subprocess, sys
BIN, BASE, WORK, PORT = sys.argv[1:5]
API = f"http://127.0.0.1:{PORT}"
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1", CI="1")
COMMON = ["--api-url", API, "--api-token", "tok", "--org", "o", "--patch-server-url", API]
CAP = os.environ.get("CAP", "1")
SUBDEPS = os.environ.get("SUBDEPS")  # e.g. "left-pad,is-number": svc/ keeps only these
def pinned(d):
    lock = json.load(open(os.path.join(d, "package-lock.json")))
    return ",".join(sorted(k.split("/")[-1] for k, v in lock.get("packages", {}).items()
                  if k.startswith("node_modules/") and "registry.npmjs.org" not in (v.get("resolved") or ""))) or "-"
for mode in ("hosted", "vendored"):
    for label, flags in (("plain", []), ("--silent", ["--silent"]), ("--json", ["--json"])):
        d = os.path.join(WORK, f"dirs-{mode}-{label.strip('-')}")
        shutil.rmtree(d, ignore_errors=True); shutil.copytree(BASE, d, symlinks=True)
        svc = os.path.join(d, "svc"); os.makedirs(svc)
        for f in ("package.json", "package-lock.json"): shutil.copy(os.path.join(BASE, f), svc)
        shutil.copytree(os.path.join(BASE, "node_modules"), os.path.join(svc, "node_modules"), symlinks=True)
        if SUBDEPS:
            keep = SUBDEPS.split(",")
            pj = json.load(open(os.path.join(svc, "package.json"))); pj["dependencies"] = {k: v for k, v in pj["dependencies"].items() if k in keep}
            json.dump(pj, open(os.path.join(svc, "package.json"), "w"))
            subprocess.run(["npm", "install", "--no-audit", "--no-fund", "--silent"], cwd=svc, env=ENV, capture_output=True)
        subprocess.run(["git", "add", "-A"], cwd=d); subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "svc"], cwd=d)
        print(f"== {mode} [{label}] cap {CAP}")
        for i in range(3):
            r = subprocess.run([BIN, "scan", "--mode", mode, "--max-new-patches", CAP, "--cwd", d, *COMMON, *flags], env=ENV, capture_output=True, text=True)
            open(d + f".run{i+1}.out", "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
            lines = [l.strip() for l in (r.stdout + r.stderr).splitlines() if any(w in l for w in ("Rollout", "not scanned", "projects_not_scanned", "Error"))]
            print(f"   run {i+1}: exit {r.returncode}: root {pinned(d)} | svc {pinned(svc)}")
            for l in lines[:4]: print(f"          {l[:300]}")
