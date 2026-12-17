#!/usr/bin/env python3
"""relrows.py <cli> <work-root>: every path-taking flag given as a relative
path, from a directory that is not --cwd. For each row: which file was
written or read (under the process directory or under --cwd), and for the
stale-document rows which document a failed run removes."""
import hashlib, json, os, shutil, subprocess, sys
CLI, ROOT = sys.argv[1], os.path.abspath(sys.argv[2])
BEFORE, AFTER, OTHER = b"before contents\n", b"after contents\n", b"another build\n"
PURL = "pkg:npm/vuln-pkg@1.0.0"; UUID = "11111111-1111-4111-8111-111111111111"
def g(d): return hashlib.sha256(b"blob %d\0" % len(d) + d).hexdigest()
def env(home, extra=None):
    e = {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_NO_CONFIG": "1",
         "SOCKET_NO_UPDATE_CHECK": "1", "SOCKET_TELEMETRY_DISABLED": "1"}
    e.update(extra or {}); return e
def run(args, home, cwd, extra=None):
    p = subprocess.run([CLI] + args, env=env(home, extra), cwd=cwd, capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
def seed(proj):
    pkg = os.path.join(proj, "node_modules", "vuln-pkg"); os.makedirs(pkg)
    open(os.path.join(pkg, "package.json"), "w").write('{"name":"vuln-pkg","version":"1.0.0"}')
    open(os.path.join(pkg, "index.js"), "wb").write(BEFORE)
    open(os.path.join(proj, "package.json"), "w").write('{"name":"my-app","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}')
    m = {"patches": {PURL: {"uuid": UUID, "exportedAt": "2024-01-01T00:00:00Z",
        "files": {"package/index.js": {"beforeHash": g(BEFORE), "afterHash": g(AFTER)}},
        "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2024-0001"], "summary": "s", "severity": "high", "description": "d"}},
        "description": "Patch", "license": "MIT", "tier": "free"}}}
    os.makedirs(os.path.join(proj, ".socket", "blobs"))
    json.dump(m, open(os.path.join(proj, ".socket", "manifest.json"), "w"), indent=2)
    open(os.path.join(proj, ".socket", "blobs", g(AFTER)), "wb").write(AFTER)
def where(top, proj, rel):
    out = []
    if os.path.lexists(os.path.join(top, rel)): out.append("process-dir")
    if os.path.lexists(os.path.join(proj, rel)): out.append("--cwd")
    return "+".join(out) or "nowhere"
def fresh(name):
    top = os.path.join(ROOT, name); shutil.rmtree(top, ignore_errors=True)
    proj = os.path.join(top, "sub", "proj"); os.makedirs(proj); home = os.path.join(top, "home"); os.makedirs(home)
    seed(proj); return top, proj, home
rows = []
def row(name, args, rel, extra=None, cwdspell="sub/proj", pre=None, absflag=False):
    top, proj, home = fresh(name)
    if pre: pre(top, proj, home)
    rc, so, se = run(args + ["--cwd", cwdspell], home, top, extra)
    w = where(top, proj, rel)
    rows.append((name, rc, w, (se.strip().splitlines() or [""])[-1][:160]))
    return top, proj, home, rc, so, se
# 1. writers
row("apply-vex", ["apply", "--offline", "--vex", "out.vex.json"], "out.vex.json")
row("apply-vex-env", ["apply", "--offline"], "out.vex.json", {"SOCKET_VEX": "out.vex.json"})
row("apply-vex-json", ["apply", "--offline", "--json", "--vex", "out.vex.json"], "out.vex.json")
def patched(top, proj, home):
    rc, so, se = run(["apply", "--offline", "--cwd", proj], home, top); assert rc == 0, se
row("vex-output", ["vex", "--output", "out.vex.json"], "out.vex.json", pre=patched)
row("vex-output-env", ["vex"], "out.vex.json", {"SOCKET_VEX_OUTPUT": "out.vex.json"}, pre=patched)
row("vex-O-dot", ["vex", "--output", "./out.vex.json"], "out.vex.json", pre=patched)
row("vex-grype-bare", ["vex", "--output", "out.vex.json", "--grype-config"], ".grype.yaml", pre=patched)
row("vex-grype-rel", ["vex", "--output", "out.vex.json", "--grype-config", "g.yaml"], "g.yaml", pre=patched)
row("vex-grype-env", ["vex", "--output", "out.vex.json"], "g.yaml", {"SOCKET_VEX_GRYPE_CONFIG": "g.yaml"}, pre=patched)
# 2. stale-document removal: a day-1 document in BOTH places, then a failing run
def day1_both(top, proj, home):
    patched(top, proj, home)
    for d in (top, proj):
        rc, so, se = run(["vex", "--cwd", proj, "--output", os.path.join(d, "out.vex.json")], home, top); assert rc == 0, se
    open(os.path.join(proj, "node_modules", "vuln-pkg", "index.js"), "wb").write(OTHER)
row("stale-apply-vex", ["apply", "--offline", "--vex", "out.vex.json"], "out.vex.json", pre=day1_both)
row("stale-vex-output", ["vex", "--output", "out.vex.json"], "out.vex.json", pre=day1_both)
row("stale-apply-vex-abs-cwd", ["apply", "--offline", "--vex", "out.vex.json"], "out.vex.json", pre=day1_both, cwdspell=None) if False else None
# 3. readers: manifest path and selection filter
def mp(top, proj, home):
    os.makedirs(os.path.join(top, "alt")); os.makedirs(os.path.join(proj, "alt"))
    shutil.copy(os.path.join(proj, ".socket", "manifest.json"), os.path.join(proj, "alt", "m.json"))
    open(os.path.join(top, "alt", "m.json"), "w").write('{"patches":{}}')
t = row("manifest-path-rel", ["list", "--json", "--manifest-path", "alt/m.json"], "alt/m.json", pre=mp)
rows[-1] = rows[-1] + ("events=%d (1 means the --cwd copy was read)" % len(json.loads(t[4]).get("events", [])),)
for r in rows: print(" | ".join(str(x) for x in r))
