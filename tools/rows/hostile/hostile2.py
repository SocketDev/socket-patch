#!/usr/bin/env python3
"""hostile2.py <cli> <work> [composer|golang|golang-g ...]: the rows hostilepurl.py leaves out. A manifest
record whose purl aims outside the package tree, for Composer and Go in agent mode (Go once as a project and
once with `-g`, which patches the module cache in place), and for Composer the metadata the lookup trusts
instead of the purl: an installed.json name, install-path and installer-name, and a `config.vendor-dir`, each
aiming at a decoy copy of the package (the same bytes, so the record's before hash matches) outside the
project. A row prints the exit status, the events, and whether the package's and the decoy's file changed.
MK_ONLY=1 makes each row's project and stops."""
import hashlib, json, os, shutil, subprocess, sys
CLI, WORK = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb" if isinstance(data, bytes) else "w").write(data)
UUID = "11111111-1111-4111-8111-111111111111"
PHP = b"<?php\nnamespace Acme;\nclass Foo {}\n"
GO = b"package evil\n\nfunc F() {}\n"

def composer(root, variant="plain"):
    """variant: how installed.json (or composer.json) is spelled. The purl of a row is separate."""
    proj = f"{root}/proj"; vendor = f"{proj}/vendor"
    w(f"{vendor}/acme/pkg/src/Foo.php", PHP); w(f"{vendor}/acme/pkg/composer.json", '{"name":"acme/pkg"}\n')
    w(f"{root}/decoy/acme/pkg/src/Foo.php", PHP); w(f"{root}/decoy/acme/pkg/composer.json", '{"name":"acme/pkg"}\n')
    entry = {"name": "acme/pkg", "version": "1.0.0", "version_normalized": "1.0.0.0", "type": "library", "install-path": "../acme/pkg"}
    cj = {"name": "x/app", "require": {"acme/pkg": "1.0.0"}}
    extra = []
    if variant == "name":            entry["name"] = "../decoy/acme/pkg"; del entry["install-path"]
    elif variant == "name2":         entry["name"] = "acme/../../../decoy/acme/pkg"; del entry["install-path"]
    elif variant == "install-rel":   entry["install-path"] = "../../../decoy/acme/pkg"
    elif variant == "install-abs":   entry["install-path"] = f"{root}/decoy/acme/pkg"
    elif variant == "install-link":  # a link inside the project that leads out of it
        os.symlink(f"{root}/decoy", f"{proj}/linked"); entry["install-path"] = "../../linked/acme/pkg"
    elif variant == "pathrepo":      # what a Composer path repository leaves: the package directory is a link to the source
        shutil.rmtree(f"{vendor}/acme/pkg"); os.symlink(f"{root}/decoy/acme/pkg", f"{vendor}/acme/pkg")
    elif variant == "installers-link":  # the same for a package composer/installers places outside vendor/
        shutil.rmtree(f"{vendor}/acme"); os.makedirs(f"{proj}/wp-content/plugins")
        os.symlink(f"{root}/decoy/acme/pkg", f"{proj}/wp-content/plugins/pkg")
        entry["type"] = "wordpress-plugin"; entry["install-path"] = "../../wp-content/plugins/pkg"
        extra.append({"name": "composer/installers", "version": "2.3.0", "version_normalized": "2.3.0.0", "type": "composer-plugin"})
    elif variant == "installer-name":
        del entry["install-path"]; entry["type"] = "wordpress-plugin"; entry["extra"] = {"installer-name": "../../../decoy/acme/pkg"}
        extra.append({"name": "composer/installers", "version": "2.3.0", "version_normalized": "2.3.0.0", "type": "composer-plugin"})
        shutil.rmtree(f"{vendor}/acme")
    elif variant == "installer-paths":
        del entry["install-path"]; entry["type"] = "wordpress-plugin"
        cj["extra"] = {"installer-paths": {"../decoy/acme/{$name}/": ["type:wordpress-plugin"]}}
        extra.append({"name": "composer/installers", "version": "2.3.0", "version_normalized": "2.3.0.0", "type": "composer-plugin"})
        shutil.rmtree(f"{vendor}/acme")
    elif variant == "vendor-dir":    # the decoy is a whole vendor tree outside the project
        cj["config"] = {"vendor-dir": "../decoy"}
        w(f"{root}/decoy/composer/installed.json", json.dumps({"packages": [entry], "dev": True, "dev-package-names": []}))
    elif variant == "vendor-dir-env": pass
    w(f"{vendor}/composer/installed.json", json.dumps({"packages": [entry] + extra, "dev": True, "dev-package-names": []}))
    w(f"{proj}/composer.json", json.dumps(cj))
    w(f"{proj}/composer.lock", json.dumps({"_readme": [], "content-hash": "0" * 32, "packages": [{"name": "acme/pkg", "version": "1.0.0",
        "dist": {"type": "zip", "url": "https://repo.example/acme-pkg-1.0.0.zip", "reference": "abc", "shasum": ""}, "type": "library"}],
        "packages-dev": [], "aliases": [], "minimum-stability": "stable", "prefer-stable": False, "prefer-lowest": False, "platform": {}, "platform-dev": {}, "plugin-api-version": "2.6.0"}))
    env = {"COMPOSER_HOME": f"{root}/home/composer"}
    if variant == "vendor-dir-env":
        env["COMPOSER_VENDOR_DIR"] = f"{root}/decoy"
        w(f"{root}/decoy/composer/installed.json", json.dumps({"packages": [entry], "dev": True, "dev-package-names": []}))
    return dict(proj=proj, env=env, key="package/src/Foo.php", body=PHP,
        real=f"{vendor}/acme/pkg/src/Foo.php", decoy=f"{root}/decoy/acme/pkg/src/Foo.php")
COMPOSER_ROWS = [  # (label, variant, purl)
    ("control", "plain", "pkg:composer/acme/pkg@1.0.0"),
    ("purl name, encoded", "plain", "pkg:composer/..%2F..%2Fdecoy%2Facme/pkg@1.0.0"),
    ("purl name, literal", "plain", "pkg:composer/../../decoy/acme/pkg@1.0.0"),
    ("purl version, encoded", "plain", "pkg:composer/acme/pkg@1.0.0%2F..%2F..%2F..%2F..%2Fdecoy%2Facme%2Fpkg"),
    ("installed name", "name", "pkg:composer/../decoy/acme/pkg@1.0.0"),
    ("installed name, deep", "name2", "pkg:composer/acme/../../../decoy/acme/pkg@1.0.0"),
    ("install-path, relative", "install-rel", "pkg:composer/acme/pkg@1.0.0"),
    ("install-path, absolute", "install-abs", "pkg:composer/acme/pkg@1.0.0"),
    ("install-path, by a link", "install-link", "pkg:composer/acme/pkg@1.0.0"),
    ("package dir is a link out", "pathrepo", "pkg:composer/acme/pkg@1.0.0"),
    ("installers dir is a link out", "installers-link", "pkg:composer/acme/pkg@1.0.0"),
    ("installer-name", "installer-name", "pkg:composer/acme/pkg@1.0.0"),
    ("installer-paths", "installer-paths", "pkg:composer/acme/pkg@1.0.0"),
    ("vendor-dir, composer.json", "vendor-dir", "pkg:composer/acme/pkg@1.0.0"),
    ("vendor-dir, environment", "vendor-dir-env", "pkg:composer/acme/pkg@1.0.0"),
]

def golang(root, variant="plain"):
    proj = f"{root}/proj"; gopath = f"{root}/gopath"; cache = f"{gopath}/pkg/mod"
    def mod(d):
        w(f"{d}/go.mod", "module example.com/evil\n\ngo 1.21\n"); w(f"{d}/lib.go", GO)
    mod(f"{cache}/example.com/evil@v1.0.0"); mod(f"{gopath}/pkg/decoy/example.com/evil@v1.0.0")
    w(f"{proj}/go.mod", "module example.com/app\n\ngo 1.21\n\nrequire example.com/evil v1.0.0\n")
    w(f"{proj}/go.sum", "example.com/evil v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.com/evil v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
    w(f"{proj}/main.go", 'package main\n\nimport _ "example.com/evil"\n\nfunc main() {}\n')
    return dict(proj=proj, env={"GOPATH": gopath, "GOFLAGS": "", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOCACHE": f"{root}/gocache"},
        key="lib.go", body=GO, real=f"{cache}/example.com/evil@v1.0.0/lib.go", decoy=f"{gopath}/pkg/decoy/example.com/evil@v1.0.0/lib.go")
GO_ROWS = [
    ("control", "plain", "pkg:golang/example.com/evil@v1.0.0"),
    ("module, encoded", "plain", "pkg:golang/..%2Fdecoy%2Fexample.com%2Fevil@v1.0.0"),
    ("module, literal", "plain", "pkg:golang/../decoy/example.com/evil@v1.0.0"),
    ("module, inner", "plain", "pkg:golang/example.com/../../decoy/example.com/evil@v1.0.0"),
    ("version, encoded", "plain", "pkg:golang/example.com/evil@v1.0.0%2F..%2F..%2F..%2Fdecoy%2Fexample.com%2Fevil%40v1.0.0"),
    ("version, literal", "plain", "pkg:golang/example.com/evil@v1.0.0/../../../decoy/example.com/evil@v1.0.0"),
]

def run(fx, root, args):
    env = {"PATH": os.environ["PATH"], "HOME": f"{root}/home", "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
           "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", **fx["env"]}
    if os.environ.get("SPMUT"): env["SPMUT"] = os.environ["SPMUT"]  # a mutant build's switch; main's binary ignores it
    os.makedirs(f"{root}/home", exist_ok=True)
    return subprocess.run([CLI] + args, cwd=fx["proj"], env=env, capture_output=True, text=True)

def tree(root):
    out = {}
    for d, _, fs in os.walk(root):
        if "/.socket" in d or d.endswith("/home") or "/home/" in d or "/gocache" in d: continue
        for f in fs:
            p = os.path.join(d, f)
            try: out[os.path.relpath(p, root)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
            except OSError: out[os.path.relpath(p, root)] = "?"
    return out

ONLY = sys.argv[3:]
for name, mk, rows, g in (("composer", composer, COMPOSER_ROWS, []), ("golang", golang, GO_ROWS, []), ("golang-g", golang, GO_ROWS, ["-g"])):
    if ONLY and name not in ONLY: continue
    print(f"== {name}")
    for label, variant, purl in rows:
        root = f"{WORK}/{name}-{label.replace(', ', '-').replace(' ', '_')}"; shutil.rmtree(root, ignore_errors=True)
        fx = mk(root, variant); after = fx["body"] + b"// patched by the row\n"
        for b in (fx["body"], after): w(f"{fx['proj']}/.socket/blobs/{gsha(b)}", b)
        w(f"{fx['proj']}/.socket/manifest.json", json.dumps({"patches": {purl: {"uuid": UUID, "exportedAt": "2026-01-01T00:00:00Z",
            "files": {fx["key"]: {"beforeHash": gsha(fx["body"]), "afterHash": gsha(after)}},
            "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
            "description": "row patch", "license": "MIT", "tier": "free"}}}))
        if os.environ.get("MK_ONLY"): print(f"  {label:26} {root}"); continue  # the project only, for a run by hand
        before = tree(root)
        for cmd in (["apply", "--offline", "--json"], ["apply", "--offline", "--force", "--json"], ["vex", "--product", "pkg:generic/app@1", "-O", "-"], ["rollback", "--offline", "--yes", "--json"]):
            p = run(fx, root, cmd[:1] + g + cmd[1:])
            try:
                e = json.loads(p.stdout)
                if "statements" in e: summ = "vex " + str([(s.get("status")) for s in e["statements"]])
                else: summ = f"{e.get('status')} " + "; ".join(f"{ev.get('action')}/{ev.get('errorCode') or ev.get('reason') or ''}" for ev in e.get("events", [])) + (f" error={e['error'].get('code')}" if e.get("error") else "")
            except Exception:
                summ = (p.stdout.strip().splitlines() or p.stderr.strip().splitlines() or [""])[-1][:160]
            now = tree(root); changed = sorted(k for k in set(before) | set(now) if before.get(k) != now.get(k))
            real = "changed" if os.path.exists(fx["real"]) and open(fx["real"], "rb").read() != fx["body"] else "as it was"
            decoy = "CHANGED" if open(fx["decoy"], "rb").read() != fx["body"] else "as it was"
            print(f"  {label:26} {' '.join(cmd[:3]):28} exit {p.returncode}  {summ[:150]}\n  {'':26} {'':28} package {real}, decoy {decoy}; files changed outside .socket: {changed}")
            before = now
