#!/usr/bin/env python3
"""agentfx.py <cli> <imm work root> <tool>...: agent-mode apply and rollback
on a bench fixture's installed package, with each file the plain run
changes made unwritable in turn (`chattr +i`).

Needs a finished immrows.py directory per tool (its w0 snapshot and cmd.sh
give the fixture and its environment). A record for one installed file is
staged offline (as tools/rows/stage.py does), `apply --offline` runs
(w0 -> wa), then `rollback --offline --yes` (wa -> wr). Per changed file:
  CLEAN  exit != 0, the tree is the starting one
  HALF   exit != 0, the tree is neither
  LIES   exit 0, the tree is not the plain run's
  SAME   exit 0, the tree is the plain run's
`.socket/` bookkeeping other than the manifest is left out of the compare."""
import glob, hashlib, json, os, re, shutil, subprocess, sys, collections
CLI, ROOT = sys.argv[1], os.path.abspath(sys.argv[2])
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()

def files(top):
    out = {}
    for dp, dn, fn in os.walk(top):
        for n in fn:
            p = os.path.join(dp, n); rel = os.path.relpath(p, top)
            if os.path.islink(p): out[rel] = "l:" + os.readlink(p)
            else: out[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest() + ":%o" % (os.stat(p).st_mode & 0o7777)
    return out
def keep(rel):
    if rel.startswith("project/.socket/"):
        return rel == "project/.socket/manifest.json"
    return not rel.startswith("oracle")
def diff(a, b):
    fa, fb = (files(a) if isinstance(a, str) else a), (files(b) if isinstance(b, str) else b)
    return sorted((("+" if r not in fa else "-" if r not in fb else "~"), r) for r in set(fa) | set(fb) if fa.get(r) != fb.get(r) and keep(r))
def unlock(top): subprocess.run(["chattr", "-R", "-i", top], capture_output=True)
def reset(work, snap):
    unlock(work)
    for n in os.listdir(work):
        p = os.path.join(work, n)
        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    subprocess.run(["cp", "-a", snap + "/.", work + "/"], check=True)
def brief(so):
    try: e = json.loads(so)
    except Exception: return "no json: " + so[:160].decode("utf-8", "replace")
    ev = collections.Counter((v.get("action"), v.get("errorCode")) for v in e.get("events", []))
    sc = [(s.get("advisory") or {}).get("code") or [f["action"] + ":" + f["path"] for f in s.get("files", [])] for s in e.get("sidecars", [])]
    return f"{e.get('status')} err={(e.get('error') or {}).get('code')} events={dict(ev)} sidecars={sc} warnings={[w.get('code') for w in e.get('warnings', [])]}"

def pick(tool, work):
    """(purl, record key, installed path) of one installed file"""
    if tool == "nuget":
        p = sorted(glob.glob(work + "/home/.nuget/packages/*/*/lib/*/*.dll"))[0]
        pkg = p.split("/home/.nuget/packages/")[1].split("/")
        return f"pkg:nuget/{pkg[0]}@{pkg[1]}", "package/" + "/".join(pkg[2:]), p
    if tool == "pip":
        p = sorted(glob.glob(work + "/project/.venv/lib/python*/site-packages/*/__init__.py"))[0]
        mod = p.split("/")[-2]
        di = glob.glob(os.path.dirname(os.path.dirname(p)) + f"/{mod}-*.dist-info")[0]
        ver = os.path.basename(di)[len(mod) + 1:-len(".dist-info")]
        return f"pkg:pypi/{mod.replace('_', '-')}@{ver}", f"{mod}/__init__.py", p
    if tool == "cargo":
        p = sorted(glob.glob(work + "/home/.cargo/registry/src/*/*/src/lib.rs"))[0]
        nv = p.split("/")[-3]; n, v = nv.rsplit("-", 1)
        return f"pkg:cargo/{n}@{v}", "package/src/lib.rs", p
    if tool == "composer":
        lock = json.load(open(work + "/project/composer.lock"))
        pk = lock["packages"][0]
        return f"pkg:composer/{pk['name']}@{pk['version'].lstrip('v')}", "package/src/Client.php", f"{work}/project/vendor/{pk['name']}/src/Client.php"
    if tool == "bundler":
        d = sorted(glob.glob(work + "/project/vendor/bundle/ruby/*/gems/*"))[0]
        nv = os.path.basename(d); n, v = nv.rsplit("-", 1)
        f = sorted(glob.glob(d + "/lib/*.rb"))[0]
        return f"pkg:gem/{n}@{v}", "package/lib/" + os.path.basename(f), f
    if tool == "golang":
        p = sorted(glob.glob(work + "/home/go/pkg/mod/golang.org/x/*/*.go"))[0]
        mv = p.split("/home/go/pkg/mod/")[1].rsplit("/", 1)[0]; m, v = mv.split("@")
        return f"pkg:golang/{m}@{v}", "package/" + os.path.basename(p), p
    raise SystemExit("no picker for " + tool)

for tool in sys.argv[3:]:
    d = f"{ROOT}/{tool}"
    cmd = open(d + "/cmd.sh").read().strip()
    prefix = cmd[:cmd.index(" scan --json")]
    work = re.search(r"GIT_CEILING_DIRECTORIES=(\S+)", cmd).group(1)
    proj = work + "/project"
    def run(args):
        p = subprocess.run(["bash", "-c", f"{prefix} {args} --cwd {proj}"], capture_output=True, timeout=300)
        return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")
    reset(work, d + "/w0")
    purl, key, path = pick(tool, work)
    before = open(path, "rb").read(); after = before + b"\n# patched\n"
    os.makedirs(proj + "/.socket/blobs", exist_ok=True)
    for b in (before, after): open(f"{proj}/.socket/blobs/{gsha(b)}", "wb").write(b)
    json.dump({"patches": {purl: {"uuid": "31111111-1111-4111-8111-111111111111", "purl": purl, "exportedAt": "2026-01-01T00:00:00Z",
        "files": {key: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
        "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
        "description": "row patch", "license": "MIT", "tier": "free"}}}, open(proj + "/.socket/manifest.json", "w"))
    for s in ("a0", "a1", "r1"): shutil.rmtree(f"{d}/{s}", ignore_errors=True)
    subprocess.run(["cp", "-a", work, d + "/a0"], check=True)
    rc, so, se = run("apply --offline --json")
    subprocess.run(["cp", "-a", work, d + "/a1"], check=True)
    ch = diff(d + "/a0", d + "/a1")
    print(f"== {tool}: {purl} {key}\n   plain apply exit {rc}: {brief(so)}\n   changed: {ch}")
    if rc != 0:
        print("   stderr:", se[-300:]); continue
    rc, so, se = run("rollback --offline --yes --json")
    subprocess.run(["cp", "-a", work, d + "/r1"], check=True)
    chr_ = diff(d + "/a1", d + "/r1")
    print(f"   plain rollback exit {rc}: {brief(so)}\n   changed: {chr_}; back to the start: {not [x for x in diff(d + '/a0', d + '/r1') if x[1] != 'project/.socket/manifest.json']}")
    for label, base, goal, args, changed in (("apply", "a0", "a1", "apply --offline --json", ch), ("rollback", "a1", "r1", "rollback --offline --yes --json", chr_)):
        for kind, rel in changed:
            if rel.startswith("project/.socket/"): continue
            reset(work, f"{d}/{base}")
            target = work + "/" + rel
            lock = target
            if kind == "+":
                lock = os.path.dirname(target)
            r = subprocess.run(["chattr", "+i", lock], capture_output=True)
            rc, so, se = run(args)
            unlock(work)
            d0, d1 = diff(f"{d}/{base}", work), diff(f"{d}/{goal}", work)
            verdict = "CLEAN" if rc != 0 and not d0 else "HALF" if rc != 0 else "SAME" if not d1 else "LIES"
            print(f"   {verdict:5} {label} with [{kind}] {os.path.relpath(lock, work)[-70:]} unwritable: exit {rc}, {brief(so)}")
            if verdict in ("HALF", "LIES"):
                print(f"         vs start: {d0[:8]}\n         vs plain run: {d1[:8]}")
                for l in se.strip().splitlines()[-3:]: print("         stderr:", l[:300])
            rc2, so2, se2 = run("apply --offline --check --json")
            print(f"         then apply --check: exit {rc2}, {brief(so2)[:260]}")
    reset(work, d + "/w0")
