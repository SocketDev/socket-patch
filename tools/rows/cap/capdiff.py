#!/usr/bin/env python3
"""capdiff.py <cli> <base project> <work dir> <api port> [mode ...]
Does `scan --max-new-patches N` land the same patches whatever the output
form? For each mode (default hosted vendored; agent needs hapi_agent.py) and
form (plain, --json, --silent, --json --silent): a fresh copy of the project,
then the capped scan RUNS times (default 3; CAP=<n>, default 1; EXTRA=<more
flags>). After each run: the exit code, the lock entries that are no longer
the registry's, the installed index.js files that hold the marker, and the
manifest's records. A row that differs from the plain form's is marked.
<base project>: an npm project of the served packages, installed, in a git
checkout (node_modules ignored)."""
import json, os, shutil, subprocess, sys
BIN, BASE, WORK, PORT = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
MODES = sys.argv[5:] or ["hosted", "vendored"]
CAP = os.environ.get("CAP", "1")
EXTRA = os.environ.get("EXTRA", "").split()
RUNS = int(os.environ.get("RUNS", "3"))
API = f"http://127.0.0.1:{PORT}"
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1", CI="1")
FORMS = [("plain", []), ("--json", ["--json"]), ("--silent", ["--silent"]), ("--json --silent", ["--json", "--silent"])]
def pinned(d):
    lock = json.load(open(os.path.join(d, "package-lock.json")))
    out = []
    for k, v in lock.get("packages", {}).items():
        if k.startswith("node_modules/") and "registry.npmjs.org" not in (v.get("resolved") or ""):
            out.append(k.split("node_modules/")[-1])
    files = sorted(n for n in os.listdir(os.path.join(d, "node_modules")) if not n.startswith(".")
                   and os.path.isfile(os.path.join(d, "node_modules", n, "index.js"))
                   and b"socket-patched" in open(os.path.join(d, "node_modules", n, "index.js"), "rb").read(200))
    man = os.path.join(d, ".socket", "manifest.json")
    recs = sorted(k.split("/")[-1].split("@")[0] for k in json.load(open(man)).get("patches", {})) if os.path.exists(man) else []
    return ["lock:" + ",".join(sorted(out)), "files:" + ",".join(files), "manifest:" + ",".join(recs)]
for mode in MODES:
    ref = None
    for label, flags in FORMS:
        d = os.path.join(WORK, f"{mode}-{label.replace(' ', '').replace('--', '')}")
        shutil.rmtree(d, ignore_errors=True); shutil.copytree(BASE, d, symlinks=True)
        row = []
        for i in range(RUNS):
            cmd = [BIN, "scan", "--mode", mode, "--max-new-patches", CAP, "--api-url", API, "--api-token", "tok", "--org", "o",
                   "--patch-server-url", API, "--cwd", d] + EXTRA + flags
            r = subprocess.run(cmd, env=ENV, capture_output=True, text=True)
            open(os.path.join(d, f"..", f"{os.path.basename(d)}.run{i+1}.out"), "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
            row.append((r.returncode, tuple(pinned(d))))
        mark = "" if ref is None or row == ref else "   <-- differs from plain"
        if ref is None: ref = row
        print(f"{mode:9} {label:15} " + " | ".join(f"exit {c}: {' '.join(p)}" for c, p in row) + mark)
