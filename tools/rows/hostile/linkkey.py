#!/usr/bin/env python3
"""linkkey.py <cli> <work>: a manifest record whose file key passes through a link inside the installed package.
An offline agent-mode npm project (a v3 lock, node_modules/lodash); the package holds `sub`, a directory, a
link to a directory outside the project, or a link to a sibling package, and `leaf.js`, a file or a link to
a file outside. The record changes `package/index.js` and one more key: an existing file behind the link
(the before hash matches), a new file behind it (no before hash), or the linked leaf. Each row runs
`apply --offline`, `apply --check`, `vex` and `rollback --offline --yes`, and prints the exit status, the
events and every file that changed outside `.socket`."""
import hashlib, json, os, shutil, subprocess, sys
CLI, WORK = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb" if isinstance(data, bytes) else "w").write(data)
UUID = "11111111-1111-4111-8111-111111111111"
IDX, VICTIM = b"module.exports = 1;\n", b"victim = 1;\n"
def mk(root, shape):
    proj = f"{root}/proj"; pkg = f"{proj}/node_modules/lodash"
    w(f"{proj}/package.json", '{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.20","minimist":"1.2.8"}}\n')
    w(f"{proj}/package-lock.json", json.dumps({"name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": True, "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "4.17.20", "minimist": "1.2.8"}},
        "node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz", "integrity": "sha512-" + "A" * 86 + "=="},
        "node_modules/minimist": {"version": "1.2.8", "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.8.tgz", "integrity": "sha512-" + "B" * 86 + "=="}}}))
    w(f"{pkg}/package.json", '{"name":"lodash","version":"4.17.20"}\n'); w(f"{pkg}/index.js", IDX)
    w(f"{proj}/node_modules/minimist/package.json", '{"name":"minimist","version":"1.2.8"}\n'); w(f"{proj}/node_modules/minimist/victim.js", VICTIM)
    w(f"{root}/outside/victim.js", VICTIM)
    if shape == "dir":      w(f"{pkg}/sub/victim.js", VICTIM)
    elif shape == "out":    os.symlink(f"{root}/outside", f"{pkg}/sub")
    elif shape == "outrel": os.symlink("../../../outside", f"{pkg}/sub")
    elif shape == "sibling": os.symlink("../minimist", f"{pkg}/sub")
    elif shape == "leaf":   os.makedirs(f"{pkg}/sub"); os.symlink(f"{root}/outside/victim.js", f"{pkg}/sub/victim.js")
    return proj
ROWS = [("a directory (control)", "dir", "existing"), ("a link out, absolute", "out", "existing"), ("a link out, relative", "outrel", "existing"),
        ("a link out, a new file", "out", "new"), ("a link to a sibling package", "sibling", "existing"), ("a linked leaf file", "leaf", "existing")]
def tree(root):
    out = {}
    for d, ds, fs in os.walk(root):
        if "/.socket" in d or d.endswith("/home"): continue
        for f in fs + [x for x in ds if os.path.islink(os.path.join(d, x))]:
            p = os.path.join(d, f)
            if os.path.islink(p): out[os.path.relpath(p, root)] = "link:" + os.readlink(p); continue
            try: out[os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
            except OSError: out[os.path.relpath(p, root)] = "?"
    return out
for label, shape, kind in ROWS:
    root = f"{WORK}/linkkey-{shape}-{kind}"; shutil.rmtree(root, ignore_errors=True)
    proj = mk(root, shape); a1, a2 = IDX + b"// patched\n", VICTIM + b"// patched\n"
    for b in (IDX, VICTIM, a1, a2): w(f"{proj}/.socket/blobs/{gsha(b)}", b)
    files = {"package/index.js": {"beforeHash": gsha(IDX), "afterHash": gsha(a1)}}
    files["package/sub/victim.js" if kind == "existing" else "package/sub/new.js"] = {"beforeHash": gsha(VICTIM) if kind == "existing" else "", "afterHash": gsha(a2)}
    w(f"{proj}/.socket/manifest.json", json.dumps({"patches": {"pkg:npm/lodash@4.17.20": {"uuid": UUID, "exportedAt": "2026-01-01T00:00:00Z", "files": files,
        "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
        "description": "row patch", "license": "MIT", "tier": "free"}}}))
    env = {"PATH": os.environ["PATH"], "HOME": f"{root}/home", "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1"}
    os.makedirs(f"{root}/home", exist_ok=True); before = tree(root); print(f"== {label} ({kind} file)")
    for cmd in (["apply", "--offline", "--json"], ["apply", "--check", "--offline", "--json"], ["vex", "--product", "pkg:generic/app@1", "-O", "-", "--offline"], ["rollback", "--offline", "--yes", "--json"]):
        p = subprocess.run([CLI] + cmd, cwd=proj, env=env, capture_output=True, text=True)
        try:
            e = json.loads(p.stdout)
            if "statements" in e: summ = "vex " + str([s.get("status") for s in e["statements"]])
            else: summ = f"{e.get('status')} " + "; ".join(f"{ev.get('action')}/{ev.get('errorCode') or ''} {(ev.get('error') or '')[:110]}" for ev in e.get("events", [])) + (f" error={e['error'].get('code')}" if e.get("error") else "")
        except Exception: summ = (p.stdout.strip().splitlines() or p.stderr.strip().splitlines() or [""])[-1][:200]
        now = tree(root); changed = sorted(k for k in set(before) | set(now) if before.get(k) != now.get(k)); before = now
        print(f"  {' '.join(cmd[:2]):22} exit {p.returncode}  {summ[:230]}\n  {'':22} changed outside .socket: {changed}")
