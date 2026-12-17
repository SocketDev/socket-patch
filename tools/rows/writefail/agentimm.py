#!/usr/bin/env python3
"""agentimm.py <cli> <work-root>: agent-mode apply, rollback and remove over
a two-file patch (and a second, one-file package) while one installed file
cannot be written (`chattr +i`). After each row: the exit code, the envelope,
which files hold patched bytes, whether the manifest still has the record,
and what `apply --check` and a standalone `vex` then say of the tree."""
import hashlib, json, os, shutil, subprocess, sys
CLI, ROOT = sys.argv[1], os.path.abspath(sys.argv[2])
def g(d): return hashlib.sha256(b"blob %d\0" % len(d) + d).hexdigest()
PK = {"vuln-pkg": ["index.js", "lib/a.js"], "other-pkg": ["main.js"]}
def before(p, f): return f"before {p} {f}\n".encode()
def after(p, f): return f"after {p} {f}\n".encode()
def env(home):
    return {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_NO_CONFIG": "1",
            "SOCKET_NO_UPDATE_CHECK": "1", "SOCKET_TELEMETRY_DISABLED": "1"}
def run(args, top):
    p = subprocess.run([CLI] + args + ["--cwd", top + "/proj"], env=env(top + "/home"), cwd=top, capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
def seed(top):
    proj = top + "/proj"; os.makedirs(top + "/home")
    m = {"patches": {}}
    os.makedirs(proj + "/.socket/blobs")
    for i, (p, fs) in enumerate(PK.items()):
        files = {}
        for f in fs:
            path = f"{proj}/node_modules/{p}/{f}"; os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "wb").write(before(p, f))
            files["package/" + f] = {"beforeHash": g(before(p, f)), "afterHash": g(after(p, f))}
            open(f"{proj}/.socket/blobs/{g(after(p, f))}", "wb").write(after(p, f))
            open(f"{proj}/.socket/blobs/{g(before(p, f))}", "wb").write(before(p, f))
        open(f"{proj}/node_modules/{p}/package.json", "w").write('{"name":"%s","version":"1.0.0"}' % p)
        m["patches"][f"pkg:npm/{p}@1.0.0"] = {"uuid": f"{i+1}1111111-1111-4111-8111-111111111111", "exportedAt": "2024-01-01T00:00:00Z",
            "files": files, "vulnerabilities": {f"GHSA-aaaa-bbbb-ccc{i}": {"cves": [f"CVE-2024-000{i}"], "summary": "s", "severity": "high", "description": "d"}},
            "description": "Patch", "license": "MIT", "tier": "free"}
    open(proj + "/package.json", "w").write('{"name":"my-app","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0","other-pkg":"1.0.0"}}')
    json.dump(m, open(proj + "/.socket/manifest.json", "w"), indent=2)
def state(top):
    out = []
    for p, fs in PK.items():
        for f in fs:
            b = open(f"{top}/proj/node_modules/{p}/{f}", "rb").read()
            out.append("P" if b == after(p, f) else "o" if b == before(p, f) else "?")
    try:
        recs = sorted(k.split("/")[-1] for k in json.load(open(top + "/proj/.socket/manifest.json"))["patches"])
    except Exception as e:
        recs = "no manifest"
    return "".join(out), recs
def brief(so):
    try: e = json.loads(so)
    except Exception: return "no json: " + so[:200]
    ev = [(v.get("action"), v.get("purl", "").split("/")[-1], v.get("errorCode")) for v in e.get("events", [])]
    return f"{e.get('status')} err={(e.get('error') or {}).get('code')} events={ev} warnings={[w.get('code') for w in e.get('warnings', [])]}"
def vexstate(top):
    out = top + "/oracle.vex.json"
    if os.path.exists(out): os.remove(out)
    rc, so, se = run(["vex", "--output", out, "--product", "pkg:npm/my-app@1.0.0"], top)
    if rc != 0 or not os.path.exists(out):
        return f"vex exit {rc}: {(se.strip().splitlines() or [''])[-1][:140]}"
    doc = json.load(open(out))
    st = sorted((s["vulnerability"]["name"], s["status"], sorted(c.get("@id", "") for p in s["products"] for c in p.get("subcomponents", []))) for s in doc["statements"])
    return f"vex exit 0: {st}"
def row(name, prep, cmd, lock):
    top = f"{ROOT}/{name}"
    subprocess.run(["chattr", "-R", "-i", top], capture_output=True); shutil.rmtree(top, ignore_errors=True); os.makedirs(top); seed(top)
    for c in prep:
        rc, so, se = run(c, top); assert rc == 0, (c, se, so)
    s0 = state(top)
    for l in lock:
        r = subprocess.run(["chattr", "+i", f"{top}/proj/{l}"], capture_output=True); assert r.returncode == 0, r.stderr
    rc, so, se = run(cmd, top)
    subprocess.run(["chattr", "-R", "-i", top], capture_output=True)
    s1 = state(top)
    rc2, so2, se2 = run(["apply", "--offline", "--check", "--json"], top)
    print(f"{name}: {' '.join(cmd)} with {lock} unwritable")
    print(f"   files {s0[0]} -> {s1[0]}   records {s0[1]} -> {s1[1]}   exit {rc}")
    print(f"   {brief(so)}")
    for l in se.strip().splitlines()[-3:]: print("   stderr:", l[:260])
    print(f"   then apply --check: exit {rc2}, {brief(so2)[:300]}")
    print(f"   then {vexstate(top)}")
A, B, C = "node_modules/vuln-pkg/index.js", "node_modules/vuln-pkg/lib/a.js", "node_modules/other-pkg/main.js"
AP = ["apply", "--offline", "--json"]
for nm, lock in (("apply-A", [A]), ("apply-B", [B]), ("apply-C", [C])):
    row(nm, [], AP, lock)
for nm, lock in (("rollback-A", [A]), ("rollback-B", [B]), ("rollback-C", [C])):
    row(nm, [AP], ["rollback", "--offline", "--yes", "--json"], lock)
for nm, lock in (("remove-A", [A]), ("remove-B", [B])):
    row(nm, [AP], ["remove", "pkg:npm/vuln-pkg@1.0.0", "--offline", "--yes", "--json"], lock)
for nm, lock in (("remove-skip-B", [B]),):
    row(nm, [AP], ["remove", "pkg:npm/vuln-pkg@1.0.0", "--offline", "--yes", "--json", "--skip-rollback"], lock)
for nm, lock in (("repair-B", [B]),):
    row(nm, [AP], ["repair", "--offline", "--json"], lock)
# the run's own state: the manifest, the blob store
M, BL = ".socket/manifest.json", ".socket/blobs"
row("rollback-manifest", [AP], ["rollback", "--offline", "--yes", "--json"], [M])
row("rollback-one-manifest", [AP], ["rollback", "pkg:npm/vuln-pkg@1.0.0", "--offline", "--yes", "--json"], [M])
row("rollback-preserve-manifest", [AP], ["rollback", "--offline", "--yes", "--json", "--preserve-state"], [M])
row("remove-manifest", [AP], ["remove", "pkg:npm/vuln-pkg@1.0.0", "--offline", "--yes", "--json"], [M])
row("remove-skip-manifest", [AP], ["remove", "pkg:npm/vuln-pkg@1.0.0", "--offline", "--yes", "--json", "--skip-rollback"], [M])
row("rollback-blobs", [AP], ["rollback", "--offline", "--yes", "--json"], [BL])
row("repair-manifest", [AP], ["repair", "--offline", "--json"], [M])
row("apply-manifest", [], AP, [M])
