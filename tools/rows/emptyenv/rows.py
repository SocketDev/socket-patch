#!/usr/bin/env python3
"""rows.py <cli> <work-dir> <names-file> [value]: every SOCKET_* variable set to one value (default: empty),
one at a time, under eight offline commands in a `git init` project that holds one agent record with no
blob. A row is printed when the exit status or the output differs from the run with the variable unset:
"An empty env value is unset" (the contract). <names-file>: one variable name per line (the names the
contract and docs/ print, or the ones the sources hold)."""
import json, os, subprocess, sys
cli, work, names = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
value = sys.argv[4] if len(sys.argv) > 4 else ""
import shutil
proj = os.path.join(work, "proj"); home = os.path.join(work, "home"); os.makedirs(home, exist_ok=True)
UUID = "11111111-1111-4111-8111-111111111111"
MANIFEST = json.dumps({"patches": {"pkg:npm/left-pad@1.3.0": {
    "uuid": UUID, "exportedAt": "2026-01-01T00:00:00Z", "files": {"package/index.js": {"beforeHash": "a" * 64, "afterHash": "b" * 64}},
    "vulnerabilities": {}, "description": "d", "license": "MIT", "tier": "free"}}})
def fresh():
    shutil.rmtree(proj, ignore_errors=True); os.makedirs(os.path.join(proj, ".socket"))
    subprocess.run(["git", "init", "-q", proj], check=True)
    open(os.path.join(proj, "package.json"), "w").write('{"name":"app","version":"1.0.0"}\n')
    open(os.path.join(proj, ".socket", "manifest.json"), "w").write(MANIFEST)
CMDS = {"list": ["list"], "scan": ["scan", "--offline", "--yes"], "apply": ["apply", "--offline"], "apply-check": ["apply", "--check", "--offline"],
        "vex": ["vex", "--product", "pkg:generic/app@1"], "rollback": ["rollback", "--offline"], "repair": ["repair", "--offline"],
        "get": ["get", UUID, "--offline"]}
base_env = {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1"}
def run(cmd, extra):
    env = dict(base_env); env.update(extra); fresh()
    r = subprocess.run([cli] + cmd, cwd=proj, env=env, capture_output=True, text=True, timeout=120)
    return r.returncode, (r.stdout + r.stderr).strip()
base = {k: run(c, {}) for k, c in CMDS.items()}
print("unset:", {k: v[0] for k, v in base.items()})
diff = 0
for name in [l.strip() for l in open(names) if l.strip()]:
    for k, c in CMDS.items():
        code, out = run(c, {name: value})
        if (code, out) != base[k]:
            diff += 1
            first = next((l for l in out.splitlines() if l not in base[k][1].splitlines()), "")
            print(f"{name}={value!r} {k}: exit {code} (unset: {base[k][0]}) | {first[:220]}")
print(f"{diff} rows differ")
