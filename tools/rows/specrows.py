#!/usr/bin/env python3
"""Rows for #2526: one project per specifier of left-pad, locked by a real
pnpm, then `socket-patch scan --mode vendored` and a frozen install of the
committed files in a fresh checkout with an empty store.
usage: specrows.py <socket-patch> <pnpm> <api origin of hapi.py serving left-pad@1.3.0> <work-dir> [spec ...]"""
import json, os, re, shutil, subprocess, sys
sp, pnpm, api, work = sys.argv[1:5]
specs = sys.argv[5:] or ["1.3.0", "^1.3.0", "~1.3.0", "1.x", "*", ">=1.0.0", ">=1 <2", "1.2.0 - 1.3.0",
    "^1.2.0 || ^2.0.0", "v1.3.0", "=1.3.0", "1.3", "1", "<2", "latest",
    "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "npm:left-pad@1.3.0", "npm:left-pad@^1.3.0", ""]
env = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", CI="1")
for k in list(env):
    if k.startswith("SOCKET_") and k not in ("SOCKET_TELEMETRY_DISABLED", "SOCKET_NO_CONFIG"): env.pop(k)
def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
shutil.rmtree(work, ignore_errors=True); os.makedirs(work)
print("| specifier | lock (specifier, version) | `scan --mode vendored` | frozen install, fresh checkout | frozen install in place, `node_modules` removed |")
print("|---|---|---|---|---|")
for i, spec in enumerate(specs):
    proj = os.path.join(work, f"p{i}"); os.makedirs(proj)
    json.dump({"name": "app", "version": "1.0.0", "private": True, "dependencies": {"left-pad": spec}},
              open(os.path.join(proj, "package.json"), "w"), indent=2)
    r = run([pnpm, "install", "--store-dir", os.path.join(work, f"store{i}")], proj)
    if r.returncode:
        print(f"| `{spec}` | install failed: {(r.stdout + r.stderr).strip().splitlines()[-1][:80]} | | | |"); continue
    lock = open(os.path.join(proj, "pnpm-lock.yaml")).read()
    m = re.search(r"left-pad:\n\s+specifier: (.*)\n\s+version: (.*)\n", lock)
    m5 = re.search(r"specifiers:\n(?:  .*\n)*?  left-pad: (.*)\n(?:.*\n)*?dependencies:\n(?:  .*\n)*?  left-pad: (.*)\n", lock)
    locked = f"`{m.group(1)}`, `{m.group(2)}`" if m else f"`{m5.group(1)}`, `{m5.group(2)}`" if m5 else "?"
    idx = os.path.realpath(os.path.join(proj, "node_modules/left-pad/index.js"))
    if not os.path.exists(idx):
        print(f"| `{spec}` | {locked} | not installed as left-pad | | |"); continue
    r = run([sp, "scan", "--mode", os.environ.get("ROW_MODE", "vendored"), "--yes", "--json", "--api-url", api, "--api-token", "tok", "--org", "o",
             "--patch-server-url", api, "--cwd", proj], proj)
    try:
        e = json.loads(r.stdout); codes = sorted({m.group(0) for m in re.finditer(r"vendor_[a-z_]+", r.stdout)})
        vend = f"exit {r.returncode}, applied {e['summary'].get('applied')}" + (f", {', '.join(codes)}" if r.returncode else "")
    except Exception as ex:
        vend = f"exit {r.returncode}, unreadable"
    open(os.path.join(proj, "vendor.out"), "w").write(r.stdout + "\n--\n" + r.stderr)
    fresh = os.path.join(work, f"f{i}"); os.makedirs(fresh)
    for f in ("package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"):
        if os.path.exists(os.path.join(proj, f)): shutil.copy(os.path.join(proj, f), fresh)
    for f in (".npmrc",):
        if os.path.exists(os.path.join(proj, f)): shutil.copy(os.path.join(proj, f), fresh)
    if os.path.isdir(os.path.join(proj, ".socket")): shutil.copytree(os.path.join(proj, ".socket"), os.path.join(fresh, ".socket"))
    def frozen(where, store):
        r = run([pnpm, "install", "--frozen-lockfile", "--store-dir", os.path.join(work, store)], where)
        out = r.stdout + r.stderr
        code = re.search(r"ERR_PNPM_[A-Z_]+", out)
        open(os.path.join(where, "frozen.out"), "w").write(out)
        try: patched = "patched" if "socket-patched" in open(os.path.join(where, "node_modules/left-pad/index.js")).read() else "unpatched"
        except OSError: patched = "not installed"
        return f"exit {r.returncode}" + (f", `{code.group(0)}`" if code else "") + f", {patched}"
    there = frozen(fresh, f"fstore{i}")
    # pnpm 7 and 8 record a file: override by its absolute path, so their
    # frozen install is bound to the project's own path: the same check in place.
    shutil.rmtree(os.path.join(proj, "node_modules"))
    here = frozen(proj, f"hstore{i}")
    print(f"| `{spec}` | {locked} | {vend} | {there} | {here} |", flush=True)
