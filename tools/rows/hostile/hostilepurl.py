#!/usr/bin/env python3
"""hostilepurl.py <cli> <work> [ecosystem ...]: a manifest record whose purl aims outside the package tree, for Cargo, gem,
NuGet and Maven in agent mode. Each ecosystem has one real package inside its cache and a decoy copy of it
(the same bytes, so the record's before hash matches) where the traversal would land. Rows: a control with
the plain purl, then the name and the version spelled as a traversal, percent-encoded and literal. A row
prints the exit status, the events, and whether the package's and the decoy's file changed."""
import hashlib, json, os, shutil, subprocess, sys, zipfile, io
CLI, WORK = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb" if isinstance(data, bytes) else "w").write(data)
UUID = "11111111-1111-4111-8111-111111111111"

def cargo(root):
    proj = f"{root}/proj"; reg = f"{proj}/.cargo/registry/src/index.crates.io-test"
    def crate(d):
        w(f"{d}/Cargo.toml", '[package]\nname = "evil"\nversion = "1.0.0"\n'); w(f"{d}/src/lib.rs", b"pub fn f() {}\n")
    crate(f"{reg}/evil-1.0.0"); crate(f"{proj}/.cargo/decoy/evil-1.0.0")
    w(f"{proj}/Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nevil = "1.0.0"\n')
    w(f"{proj}/Cargo.lock", 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "evil",\n]\n\n[[package]]\nname = "evil"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "' + "0"*64 + '"\n')
    w(f"{proj}/src/main.rs", "fn main() {}\n")
    return dict(proj=proj, env={"CARGO_HOME": f"{proj}/.cargo"}, key="src/lib.rs", body=b"pub fn f() {}\n",
        real=f"{reg}/evil-1.0.0/src/lib.rs", decoy=f"{proj}/.cargo/decoy/evil-1.0.0/src/lib.rs",
        purls=[("control", "pkg:cargo/evil@1.0.0"),
               ("name, encoded", "pkg:cargo/..%2F..%2F..%2Fdecoy%2Fevil@1.0.0"),
               ("name, literal", "pkg:cargo/../../../decoy/evil@1.0.0"),
               ("version, encoded", "pkg:cargo/evil@1.0.0%2F..%2F..%2F..%2F..%2Fdecoy%2Fevil-1.0.0"),
               ("version, literal", "pkg:cargo/evil@1.0.0/../../../../decoy/evil-1.0.0")])

def gem(root):
    proj = f"{root}/proj"; home = f"{proj}/vendor/bundle/ruby/3.3.0"
    def g(base):
        w(f"{base}/gems/evil-1.0.0/lib/evil.rb", b"module Evil; end\n")
        w(f"{base}/specifications/evil-1.0.0.gemspec", 'Gem::Specification.new do |s|\n  s.name = "evil"\n  s.version = "1.0.0"\n  s.require_paths = ["lib"]\nend\n')
    g(home); g(f"{proj}/vendor/decoy")
    w(f"{proj}/Gemfile", 'source "https://rubygems.org"\ngem "evil", "1.0.0"\n')
    w(f"{proj}/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    evil (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  evil (= 1.0.0)\n\nBUNDLED WITH\n   2.5.22\n")
    w(f"{proj}/.bundle/config", '---\nBUNDLE_PATH: "vendor/bundle"\n')
    return dict(proj=proj, env={}, key="lib/evil.rb", body=b"module Evil; end\n",
        real=f"{home}/gems/evil-1.0.0/lib/evil.rb", decoy=f"{proj}/vendor/decoy/gems/evil-1.0.0/lib/evil.rb",
        purls=[("control", "pkg:gem/evil@1.0.0"),
               ("name, encoded", "pkg:gem/..%2F..%2F..%2F..%2Fdecoy%2Fgems%2Fevil@1.0.0"),
               ("name, literal", "pkg:gem/../../../../decoy/gems/evil@1.0.0"),
               ("version, encoded", "pkg:gem/evil@1.0.0%2F..%2F..%2F..%2F..%2F..%2Fdecoy%2Fgems%2Fevil-1.0.0"),
               ("version, literal", "pkg:gem/evil@1.0.0/../../../../../decoy/gems/evil-1.0.0")])

def nuget(root):
    proj = f"{root}/proj"; pk = f"{root}/nuget"
    def n(d):
        w(f"{d}/LICENSE.md", b"Fx.Alpha license\n"); w(f"{d}/lib/net8.0/Fx.dll", b"MZ dll")
        w(f"{d}/fx.alpha.nuspec", '<?xml version="1.0"?><package><metadata><id>Fx.Alpha</id><version>1.0.0</version></metadata></package>')
    n(f"{pk}/fx.alpha/1.0.0"); n(f"{root}/decoy/fx.alpha/1.0.0")
    w(f"{proj}/app.csproj", '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RestorePackagesWithLockFile>true</RestorePackagesWithLockFile></PropertyGroup><ItemGroup><PackageReference Include="Fx.Alpha" Version="1.0.0" /></ItemGroup></Project>')
    w(f"{proj}/packages.lock.json", '{"version":1,"dependencies":{"net8.0":{"Fx.Alpha":{"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0","contentHash":"aGFzaA=="}}}}')
    return dict(proj=proj, env={"NUGET_PACKAGES": pk}, key="LICENSE.md", body=b"Fx.Alpha license\n",
        real=f"{pk}/fx.alpha/1.0.0/LICENSE.md", decoy=f"{root}/decoy/fx.alpha/1.0.0/LICENSE.md",
        purls=[("control", "pkg:nuget/Fx.Alpha@1.0.0"),
               ("name, encoded", "pkg:nuget/..%2Fdecoy%2Ffx.alpha@1.0.0"),
               ("name, literal", "pkg:nuget/../decoy/fx.alpha@1.0.0"),
               ("version, encoded", "pkg:nuget/Fx.Alpha@1.0.0%2F..%2F..%2F..%2Fdecoy%2Ffx.alpha%2F1.0.0"),
               ("version, literal", "pkg:nuget/Fx.Alpha@1.0.0/../../../decoy/fx.alpha/1.0.0")])

def maven(root):
    proj = f"{root}/proj"; m2 = f"{root}/m2"
    POM = b"<project><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.0</version></project>\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z: z.writestr("com/example/Lib.class", b"\xca\xfe\xba\xbe not a class")
    def m(d):
        w(f"{d}/lib-2.0.pom", POM); w(f"{d}/lib-2.0.jar", buf.getvalue())
        w(f"{d}/_remote.repositories", "#NOTE\nlib-2.0.jar>central=\nlib-2.0.pom>central=\n")
    m(f"{m2}/com/example/lib/2.0"); m(f"{root}/decoy/com/example/lib/2.0")
    w(f"{proj}/pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>com.x</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.0</version></dependency></dependencies></project>\n")
    return dict(proj=proj, env={"MAVEN_REPO_LOCAL": m2}, key="package/lib-2.0.pom", body=POM,
        real=f"{m2}/com/example/lib/2.0/lib-2.0.pom", decoy=f"{root}/decoy/com/example/lib/2.0/lib-2.0.pom",
        purls=[("control", "pkg:maven/com.example/lib@2.0"),
               ("artifact, encoded", "pkg:maven/com.example/..%2F..%2F..%2Fdecoy%2Fcom%2Fexample%2Flib@2.0"),
               ("group, encoded", "pkg:maven/..%2Fdecoy%2Fcom.example/lib@2.0"),
               ("version, encoded", "pkg:maven/com.example/lib@2.0%2F..%2F..%2F..%2F..%2F..%2Fdecoy%2Fcom%2Fexample%2Flib%2F2.0"),
               ("version, literal", "pkg:maven/com.example/lib@2.0/../../../../../decoy/com/example/lib/2.0")])

def run(fx, root, args):
    env = {"PATH": os.environ["PATH"], "HOME": f"{root}/home", "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
           "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", **fx["env"]}
    if os.environ.get("SPMUT"): env["SPMUT"] = os.environ["SPMUT"]  # a mutant build's switch; main's binary ignores it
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
for name, mk in (("cargo", cargo), ("gem", gem), ("nuget", nuget), ("maven", maven)):
    if ONLY and name not in ONLY: continue
    print(f"== {name}")
    probe = mk(f"{WORK}/{name}-probe")
    for label, purl in probe["purls"]:
        root = f"{WORK}/{name}-{label.replace(', ', '-')}"; shutil.rmtree(root, ignore_errors=True)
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
            decoy = "CHANGED" if open(fx["decoy"], "rb").read() != fx["body"] else "as it was"
            print(f"  {label:18} {' '.join(cmd[:3]):28} exit {p.returncode}  {summ[:150]}\n  {'':18} {'':28} package {real}, decoy {decoy}; files changed outside .socket: {changed}")
            before = now
