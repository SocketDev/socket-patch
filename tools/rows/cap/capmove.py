#!/usr/bin/env python3
"""capmove.py <cli> <base project> <work dir> <api port>
A project patched in one mode (no cap), then `scan --mode <other>
--max-new-patches 1`: what each lock entry is after every run. Each form
(plain, --json) on its own copy."""
import json, os, shutil, subprocess, sys
BIN, BASE, WORK, PORT = sys.argv[1:5]
API = f"http://127.0.0.1:{PORT}"
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1", CI="1")
COMMON = ["--api-url", API, "--api-token", "tok", "--org", "o", "--patch-server-url", API]
def state(d):
    lock = json.load(open(os.path.join(d, "package-lock.json")))
    out = []
    for k, v in sorted(lock.get("packages", {}).items()):
        if not k.startswith("node_modules/"): continue
        r = v.get("resolved") or ""
        kind = "registry" if "registry.npmjs.org" in r else "hosted" if "127.0.0.1" in r else "vendored" if ".socket/vendor" in r else r[:40]
        out.append(f"{k.split('/')[-1]}={kind}")
    return " ".join(out)
def sp(d, *args):
    r = subprocess.run([BIN, *args, "--cwd", d, *COMMON], env=ENV, capture_output=True, text=True)
    return r
for first, second in (("hosted", "vendored"), ("vendored", "hosted")):
    for label, flags in (("plain", []), ("--json", ["--json"])):
        d = os.path.join(WORK, f"{first}-to-{second}-{label.strip('-')}")
        shutil.rmtree(d, ignore_errors=True); shutil.copytree(BASE, d, symlinks=True)
        r = sp(d, "scan", "--mode", first)
        print(f"== {first} then {second} --max-new-patches 1 [{label}]")
        print(f"   scan --mode {first}: exit {r.returncode}: {state(d)}")
        for i in range(3):
            r = sp(d, "scan", "--mode", second, "--max-new-patches", "1", *flags)
            open(d + f".run{i+1}.out", "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
            tail = ""
            if not flags:
                tail = " ; ".join(l.strip() for l in (r.stdout + r.stderr).splitlines() if any(w in l for w in ("Rollout", "deferred", "Patched", "Vendored", "Switched", "Error", "rror:", "new patch")))[:420]
            else:
                try:
                    j = json.loads(r.stdout); tail = f"status {j.get('status')} rollout {json.dumps(j.get('rollout'))[:260]}"
                except Exception as e: tail = f"(stdout not JSON: {r.stdout[:120]!r})"
            print(f"   run {i+1}: exit {r.returncode}: {state(d)}\n          {tail}")
