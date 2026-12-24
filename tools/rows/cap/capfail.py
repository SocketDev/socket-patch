#!/usr/bin/env python3
"""capfail.py <cli> <base project> <work dir> <proxy port> <upstream port> <rules file> [mode ...]
A capped scan over incomplete data, by mode, failure and output form. For
each mode (default agent hosted vendored), each failure (RULES, default: a
failed batch that holds the top-ranked package, with --batch-size 1; a
failed by-package lookup for it) and each form (plain, --json, --silent): a
fresh copy of the project, the capped scan (CAP, default 1) RUNS times
(default 1) with the failure in place, then once with the failure lifted.
After each run: the exit code, what is patched (lock entries off the
registry, patched files, manifest records), whether the run warned
`rollout_incomplete_lookup`, and the Rollout line or block.
<base project>: see capdiff.py. The proxy is failproxy.py in front of
hapi_agent.py."""
import json, os, shutil, subprocess, sys
BIN, BASE, WORK, PORT, UP, RULES = sys.argv[1:7]
MODES = sys.argv[7:] or ["agent", "hosted", "vendored"]
CAP = os.environ.get("CAP", "1"); RUNS = int(os.environ.get("RUNS", "1"))
TOP = os.environ.get("TOP", "is-number")
FAILS = [("batch", f"batch {TOP}", ["--batch-size", "1"]), ("by-package", f"bypkg {TOP}", [])]
if os.environ.get("ONLY"): FAILS = [f for f in FAILS if f[0] in os.environ["ONLY"].split(",")]
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1", CI="1")
FORMS = [("plain", []), ("--json", ["--json"]), ("--silent", ["--silent"])]
def state(d):
    lock = json.load(open(os.path.join(d, "package-lock.json")))
    out = sorted(k.split("node_modules/")[-1] for k, v in lock.get("packages", {}).items()
                 if k.startswith("node_modules/") and "registry.npmjs.org" not in (v.get("resolved") or ""))
    nm = os.path.join(d, "node_modules")
    files = sorted(n for n in os.listdir(nm) if os.path.isfile(os.path.join(nm, n, "index.js"))
                   and b"socket-patched" in open(os.path.join(nm, n, "index.js"), "rb").read(200))
    man = os.path.join(d, ".socket", "manifest.json")
    recs = sorted(k.split("/")[-1].split("@")[0] for k in json.load(open(man)).get("patches", {})) if os.path.exists(man) else []
    return "lock[%s] files[%s] manifest[%s]" % (",".join(out), ",".join(files), ",".join(recs))
def summary(r, js):
    if js:
        try: v = json.loads(r.stdout)
        except Exception: return "stdout is not JSON: " + r.stdout[:120].replace("\n", " ")
        codes = sorted({w.get("code") for w in v.get("warnings", [])})
        ro = v.get("rollout", {})
        return "status=%s counts=%s warnings=%s" % (v.get("status"), json.dumps(ro.get("counts")), ",".join(codes))
    text = r.stdout + r.stderr
    warned = "rollout_incomplete_lookup" in text
    line = next((l for l in text.splitlines() if l.startswith("Rollout:")), "(no Rollout line)")
    return "warned=%s %s" % (warned, line)
for mode in MODES:
    for fname, rule, extra in FAILS:
        for label, flags in FORMS:
            d = os.path.join(WORK, f"{mode}-{fname}-{label.replace('--', '') or 'plain'}")
            shutil.rmtree(d, ignore_errors=True); shutil.copytree(BASE, d, symlinks=True)
            cmd = [BIN, "scan", "--mode", mode, "--max-new-patches", CAP, "--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "tok",
                   "--org", "o", "--patch-server-url", f"http://127.0.0.1:{UP}", "--yes", "--cwd", d] + extra + flags
            for i in range(RUNS + 1):
                open(RULES, "w").write(rule + "\n" if i < RUNS else "")
                r = subprocess.run(cmd, env=ENV, capture_output=True, text=True)
                open(f"{d}.run{i+1}.out", "w").write(r.stdout + "\n--stderr--\n" + r.stderr)
                tag = "failing" if i < RUNS else "lifted "
                print(f"{mode:9} {fname:10} {label:9} {tag} exit {r.returncode}: {state(d)} | {summary(r, '--json' in flags)}")
open(RULES, "w").write("")
