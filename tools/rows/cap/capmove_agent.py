#!/usr/bin/env python3
"""capmove_agent.py <cli> <base project> <work dir> <api port>
capmove.py for the moves that start or end in agent mode: a project patched
in one mode (no cap), then `scan --mode <other> --max-new-patches 1` three
times. After each run: each lock entry (registry, hosted, vendored), the
installed files that hold the marker and the manifest's records. Needs
hapi_agent.py (the blobs agent mode downloads). PAIRS="agent:hosted ..."
picks the moves; each form (plain, --json) on its own copy."""
import json, os, shutil, subprocess, sys
BIN, BASE, WORK, PORT = sys.argv[1:5]
API = f"http://127.0.0.1:{PORT}"
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1", CI="1")
COMMON = ["--api-url", API, "--api-token", "tok", "--org", "o", "--patch-server-url", API, "--yes"]
PAIRS = [p.split(":") for p in os.environ.get("PAIRS", "agent:hosted agent:vendored hosted:agent vendored:agent").split()]
def state(d):
    lock = json.load(open(os.path.join(d, "package-lock.json")))
    out = []
    for k, v in sorted(lock.get("packages", {}).items()):
        if not k.startswith("node_modules/"): continue
        r = v.get("resolved") or ""
        kind = "registry" if "registry.npmjs.org" in r else "hosted" if "127.0.0.1" in r else "vendored" if ".socket/vendor" in r else r[:40]
        out.append(f"{k.split('/')[-1]}={kind}")
    nm = os.path.join(d, "node_modules")
    files = sorted(n for n in os.listdir(nm) if os.path.isfile(os.path.join(nm, n, "index.js"))
                   and b"socket-patched" in open(os.path.join(nm, n, "index.js"), "rb").read(200))
    man = os.path.join(d, ".socket", "manifest.json")
    recs = sorted(k.split("/")[-1].split("@")[0] for k in json.load(open(man)).get("patches", {})) if os.path.exists(man) else []
    return " ".join(out) + " | files[%s] manifest[%s]" % (",".join(files), ",".join(recs))
def sp(d, *args):
    return subprocess.run([BIN, *args, "--cwd", d, *COMMON], env=ENV, capture_output=True, text=True)
for first, second in PAIRS:
    for label, flags in (("plain", []), ("--json", ["--json"])):
        d = os.path.join(WORK, f"{first}-to-{second}-{label.strip('-')}")
        shutil.rmtree(d, ignore_errors=True); shutil.copytree(BASE, d, symlinks=True)
        r = sp(d, "scan", "--mode", first)
        open(d + ".run0.out", "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
        print(f"== {first} then {second} --max-new-patches 1 [{label}]")
        print(f"   scan --mode {first}: exit {r.returncode}: {state(d)}")
        for i in range(3):
            r = sp(d, "scan", "--mode", second, "--max-new-patches", "1", *flags)
            open(d + f".run{i+1}.out", "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
            if not flags:
                tail = " ; ".join(l.strip() for l in (r.stdout + r.stderr).splitlines() if any(w in l for w in ("Rollout", "deferred", "Patched", "Vendored", "Switched", "Error", "rror:", "new patch", "Applied")))[:520]
            else:
                try:
                    j = json.loads(r.stdout); tail = f"status {j.get('status')} rollout {json.dumps(j.get('rollout'))[:300]}"
                except Exception: tail = f"(stdout not JSON: {r.stdout[:120]!r})"
            print(f"   run {i+1}: exit {r.returncode}: {state(d)}\n          {tail}")
