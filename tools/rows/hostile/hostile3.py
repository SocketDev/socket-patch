#!/usr/bin/env python3
"""hostile3.py <cli> <work> [pypi|npm-flat|npm-bun|npm-vlt ...]: the rows of hostilepurl.py for a PyPI release in a
project `.venv` and for an npm package in three layouts (a flat `node_modules`, Bun's isolated `.bun` store, vlt's
`.vlt` store). One real package and a decoy copy of it (the same bytes) where a traversal would land; a control with
the plain purl, then the name, the scope and the version spelled as a traversal, percent-encoded and literal. Each
row runs `apply --offline`, `apply --offline --force`, `vex` and `rollback --offline --yes`."""
import hashlib, json, os, shutil, subprocess, sys
CLI, WORK = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb" if isinstance(data, bytes) else "w").write(data)
UUID = "11111111-1111-4111-8111-111111111111"

def pypi(root):
    proj = f"{root}/proj"; site = f"{proj}/.venv/lib/python3.13/site-packages"
    BODY = b"def f():\n    return 1\n"
    def dist(s, version="1.0.0"):
        w(f"{s}/evil/__init__.py", BODY)
        w(f"{s}/evil-{version}.dist-info/METADATA", f"Metadata-Version: 2.1\nName: evil\nVersion: {version}\n")
        w(f"{s}/evil-{version}.dist-info/RECORD", f"evil/__init__.py,,\nevil-{version}.dist-info/METADATA,,\nevil-{version}.dist-info/RECORD,,\n")
        w(f"{s}/evil-{version}.dist-info/INSTALLER", "pip\n")
    dist(site); dist(f"{proj}/decoy/site")
    w(f"{proj}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.13.0\n")
    w(f"{proj}/requirements.txt", "evil==1.0.0\n")
    up = "..%2F..%2F..%2F..%2F..%2Fdecoy%2Fsite%2F"
    return dict(proj=proj, env={}, key="evil/__init__.py", body=BODY,
        real=f"{site}/evil/__init__.py", decoy=f"{proj}/decoy/site/evil/__init__.py",
        purls=[("control", "pkg:pypi/evil@1.0.0"),
               ("name, encoded", f"pkg:pypi/{up}evil@1.0.0"),
               ("name, literal", "pkg:pypi/../../../../../decoy/site/evil@1.0.0"),
               ("version, encoded", f"pkg:pypi/evil@1.0.0.dist-info%2F{up}evil-1.0.0"),
               ("version, literal", "pkg:pypi/evil@1.0.0.dist-info/../../../../../decoy/site/evil-1.0.0"),
               ("version, dotdot", "pkg:pypi/evil@.."),
               ("qualifier, artifact", f"pkg:pypi/evil@1.0.0?artifact_id={up}evil")])

PKG = '{"name":"evil","version":"1.0.0","main":"index.js"}\n'
JS = b"module.exports = 1;\n"
def npm_common(proj):
    w(f"{proj}/package.json", '{"name":"app","version":"1.0.0","dependencies":{"evil":"1.0.0"}}\n')
    w(f"{proj}/decoy/evil/package.json", PKG); w(f"{proj}/decoy/evil/index.js", JS)
    w(f"{proj}/decoy/@s/evil/package.json", PKG); w(f"{proj}/decoy/@s/evil/index.js", JS)
def npm_purls(up, upv):
    return [("control", "pkg:npm/evil@1.0.0"),
            ("name, encoded", f"pkg:npm/{up}decoy%2Fevil@1.0.0"),
            ("name, literal", f"pkg:npm/{up.replace('%2F', '/')}decoy/evil@1.0.0"),
            ("scope, dotdot", "pkg:npm/../decoy/evil@1.0.0"),
            ("scope, encoded", "pkg:npm/%2E%2E%2Fdecoy/evil@1.0.0"),
            ("scope, at-dotdot", "pkg:npm/%40..%2Fdecoy%2F%40s/evil@1.0.0"),
            ("version, encoded", f"pkg:npm/evil@1.0.0%2F{upv}decoy%2Fevil"),
            ("version, literal", f"pkg:npm/evil@1.0.0/{upv.replace('%2F', '/')}decoy/evil")]

def npm_flat(root):
    proj = f"{root}/proj"; npm_common(proj)
    w(f"{proj}/node_modules/evil/package.json", PKG); w(f"{proj}/node_modules/evil/index.js", JS)
    w(f"{proj}/package-lock.json", json.dumps({"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "app", "version": "1.0.0", "dependencies": {"evil": "1.0.0"}}, "node_modules/evil": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz", "integrity": "sha512-" + "A" * 86 + "=="}}}))
    return dict(proj=proj, env={}, key="package/index.js", body=JS, real=f"{proj}/node_modules/evil/index.js", decoy=f"{proj}/decoy/evil/index.js",
                purls=npm_purls("..%2F", "..%2F..%2F..%2F"))

def npm_bun(root):
    proj = f"{root}/proj"; npm_common(proj); e = f"{proj}/node_modules/.bun/evil@1.0.0/node_modules/evil"
    w(f"{e}/package.json", PKG); w(f"{e}/index.js", JS)
    os.symlink(".bun/evil@1.0.0/node_modules/evil", f"{proj}/node_modules/evil")
    w(f"{proj}/bun.lock", '{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": {\n      "name": "app",\n      "dependencies": {\n        "evil": "1.0.0",\n      },\n    },\n  },\n  "packages": {\n    "evil": ["evil@1.0.0", "", {}, "sha512-' + "A" * 86 + '=="],\n  }\n}\n')
    # a decoy shaped like a store entry as well, where a version traversal out of `.bun` would land; outside the
    # project, since a `node_modules` anywhere below the project is one the crawl reads by itself
    d = f"{root}/decoy/evil@1.0.0/node_modules/evil"; w(f"{d}/package.json", PKG); w(f"{d}/index.js", JS)
    return dict(proj=proj, env={}, key="package/index.js", body=JS, real=f"{e}/index.js", decoy=f"{proj}/decoy/evil/index.js", decoy2=f"{d}/index.js",
                purls=npm_purls("..%2F", "..%2F..%2F..%2F") + [("version, store entry", "pkg:npm/evil@1.0.0%2F..%2F..%2F..%2F..%2Fdecoy%2Fevil@1.0.0")])

def npm_vlt(root):
    proj = f"{root}/proj"; npm_common(proj); e = f"{proj}/node_modules/.vlt/\u00b7\u00b7evil@1.0.0/node_modules/evil"
    w(f"{e}/package.json", PKG); w(f"{e}/index.js", JS)
    os.symlink(".vlt/\u00b7\u00b7evil@1.0.0/node_modules/evil", f"{proj}/node_modules/evil")
    w(f"{proj}/vlt.json", "{}\n")
    w(f"{proj}/vlt-lock.json", json.dumps({"lockfileVersion": 0, "options": {}, "nodes": {"\u00b7\u00b7evil@1.0.0": [0, "evil", "sha512-" + "A" * 86 + "=="]}, "edges": {"file\u00b7. evil": "prod 1.0.0 \u00b7\u00b7evil@1.0.0"}}))
    d = f"{root}/decoy/\u00b7\u00b7evil@1.0.0/node_modules/evil"; w(f"{d}/package.json", PKG); w(f"{d}/index.js", JS)
    return dict(proj=proj, env={}, key="package/index.js", body=JS, real=f"{e}/index.js", decoy=f"{proj}/decoy/evil/index.js", decoy2=f"{d}/index.js",
                purls=npm_purls("..%2F", "..%2F..%2F..%2F") + [("version, store entry", "pkg:npm/evil@1.0.0%2F..%2F..%2F..%2F..%2Fdecoy%2F%C2%B7%C2%B7evil@1.0.0")])

def run(fx, root, args):
    env = {"PATH": os.environ["PATH"], "HOME": f"{root}/home", "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
           "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", **fx["env"]}
    os.makedirs(f"{root}/home", exist_ok=True)
    return subprocess.run([CLI] + args, cwd=fx["proj"], env=env, capture_output=True, text=True)

def tree(root):
    out = {}
    for d, _, fs in os.walk(root):
        if "/.socket" in d or d.endswith("/home"): continue
        for f in fs:
            p = os.path.join(d, f)
            try: out[os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
            except OSError: out[os.path.relpath(p, root)] = "?"
    return out

ONLY = sys.argv[3:]
for name, mk in (("pypi", pypi), ("npm-flat", npm_flat), ("npm-bun", npm_bun), ("npm-vlt", npm_vlt)):
    if ONLY and name not in ONLY: continue
    print(f"== {name}")
    probe = mk(f"{WORK}/{name}-probe")
    for label, purl in probe["purls"]:
        root = f"{WORK}/{name}-{label.replace(', ', '-').replace(' ', '-')}"; shutil.rmtree(root, ignore_errors=True)
        fx = mk(root); after = fx["body"] + b"# patched by the row\n"
        for b in (fx["body"], after): w(f"{fx['proj']}/.socket/blobs/{gsha(b)}", b)
        w(f"{fx['proj']}/.socket/manifest.json", json.dumps({"patches": {purl: {"uuid": UUID, "exportedAt": "2026-01-01T00:00:00Z",
            "files": {fx["key"]: {"beforeHash": gsha(fx["body"]), "afterHash": gsha(after)}},
            "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
            "description": "row patch", "license": "MIT", "tier": "free"}}}))
        before = tree(root)
        for cmd in (["apply", "--offline", "--json"], ["apply", "--offline", "--force", "--json"], ["vex", "--product", "pkg:generic/app@1", "-O", "-"], ["rollback", "--offline", "--yes", "--json"]):
            p = run(fx, root, cmd)
            try:
                e = json.loads(p.stdout)
                if "statements" in e: summ = "vex " + str([(s.get("status")) for s in e["statements"]])
                else: summ = f"{e.get('status')} " + "; ".join(f"{ev.get('action')}/{ev.get('errorCode') or ev.get('reason') or ''}" for ev in e.get("events", [])) + (f" error={e['error'].get('code')}" if e.get("error") else "")
            except Exception:
                summ = (p.stdout.strip().splitlines() or p.stderr.strip().splitlines() or [""])[-1][:160]
            now = tree(root); changed = sorted(k for k in set(before) | set(now) if before.get(k) != now.get(k))
            real = "changed" if open(fx["real"], "rb").read() != fx["body"] else "as it was"
            decoys = [fx["decoy"]] + ([fx["decoy2"]] if fx.get("decoy2") else [])
            decoy = "CHANGED" if any(open(d, "rb").read() != fx["body"] for d in decoys) else "as it was"
            print(f"  {label:20} {' '.join(cmd[:3]):28} exit {p.returncode}  {summ[:150]}\n  {'':20} {'':28} package {real}, decoy {decoy}; files changed outside .socket: {changed}")
            before = now
