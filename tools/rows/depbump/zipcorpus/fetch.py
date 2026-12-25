#!/usr/bin/env python3
"""Download a corpus of real registry archives: wheels, nupkgs, Go module zips, jars.
usage: fetch.py <kind> <outdir>   kind: whl | nupkg | gozip | jar
Reads names on stdin, one per line. Uses curl (the session's proxy settings)."""
import json, subprocess, sys, os, concurrent.futures as cf

CAP = 30 * 1024 * 1024

def curl(url, out=None):
    cmd = ["curl", "-sS", "-L", "--fail", "--max-time", "120", url]
    if out:
        cmd += ["-o", out, "--max-filesize", str(CAP)]
        return subprocess.run(cmd, capture_output=True).returncode == 0
    r = subprocess.run(cmd, capture_output=True)
    return r.stdout if r.returncode == 0 else None

def whl(name, outdir):
    meta = curl(f"https://pypi.org/pypi/{name}/json")
    if not meta:
        return [f"{name}: no metadata"]
    urls = [u for u in json.loads(meta)["urls"] if u["packagetype"] == "bdist_wheel" and u["size"] <= CAP]
    pick = []
    for want in ("none-any", "manylinux", "win_amd64", "macosx", "musllinux"):
        for u in urls:
            if want in u["filename"] and "x86_64" in u["filename"] + "x86_64" * (want in ("none-any", "win_amd64")):
                pick.append(u)
                break
        if pick and want == "none-any":
            break
    got = []
    for u in pick:
        out = os.path.join(outdir, u["filename"])
        if os.path.exists(out) or curl(u["url"], out):
            got.append(u["filename"])
    return got or [f"{name}: no wheel"]

def nupkg(name, outdir):
    low = name.lower()
    idx = curl(f"https://api.nuget.org/v3-flatcontainer/{low}/index.json")
    if not idx:
        return [f"{name}: no index"]
    vs = json.loads(idx)["versions"]
    stable = [v for v in vs if "-" not in v] or vs
    pick = {stable[0], stable[len(stable) // 2], stable[-1]}
    got = []
    for v in sorted(pick):
        out = os.path.join(outdir, f"{low}.{v}.nupkg")
        if os.path.exists(out) or curl(f"https://api.nuget.org/v3-flatcontainer/{low}/{v}/{low}.{v}.nupkg", out):
            got.append(os.path.basename(out))
    return got or [f"{name}: nothing"]

def goesc(mod):
    return "".join("!" + c.lower() if c.isupper() else c for c in mod)

def gozip(name, outdir):
    esc = goesc(name)
    lst = curl(f"https://proxy.golang.org/{esc}/@v/list")
    if not lst:
        return [f"{name}: no list"]
    vs = [v for v in lst.decode().split() if "-" not in v] or lst.decode().split()
    if not vs:
        latest = curl(f"https://proxy.golang.org/{esc}/@latest")
        vs = [json.loads(latest)["Version"]] if latest else []
    def key(v):
        try:
            return tuple(int(x) for x in v.lstrip("v").split("+")[0].split("."))
        except ValueError:
            return (0,)
    vs.sort(key=key)
    pick = {vs[0], vs[-1]} if vs else set()
    got = []
    for v in sorted(pick):
        out = os.path.join(outdir, esc.replace("/", "_") + "@" + v + ".zip")
        if os.path.exists(out) or curl(f"https://proxy.golang.org/{esc}/@v/{v}.zip", out):
            got.append(os.path.basename(out))
    return got or [f"{name}: nothing"]

def jar(name, outdir):
    # group:artifact[:version]
    parts = name.split(":")
    g, a = parts[0], parts[1]
    base = f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}"
    if len(parts) > 2:
        vs = [parts[2]]
    else:
        meta = curl(f"{base}/maven-metadata.xml")
        if not meta:
            return [f"{name}: no metadata"]
        import re
        allv = re.findall(r"<version>([^<]+)</version>", meta.decode())
        rel = [v for v in allv if not re.search(r"(?i)alpha|beta|rc|snapshot|-m\d|\.m\d|cr\d|ea|preview|dev", v)] or allv
        vs = sorted({rel[0], rel[len(rel) // 2], rel[-1]})
    got = []
    for v in vs:
        out = os.path.join(outdir, f"{a}-{v}.jar")
        if os.path.exists(out) or curl(f"{base}/{v}/{a}-{v}.jar", out):
            got.append(os.path.basename(out))
    return got or [f"{name}: nothing"]

kind, outdir = sys.argv[1], sys.argv[2]
names = [l.strip() for l in sys.stdin if l.strip() and not l.startswith("#")]
fn = {"whl": whl, "nupkg": nupkg, "gozip": gozip, "jar": jar}[kind]
with cf.ThreadPoolExecutor(12) as ex:
    for res in ex.map(lambda n: fn(n, outdir), names):
        for r in res:
            if ": " in r:
                print("MISS", r, flush=True)
print("files:", len(os.listdir(outdir)))
