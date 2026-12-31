#!/usr/bin/env python3
"""hashorder: the same agent-mode commands N times over one project, every output compared.

usage: run.py <cli> <work dir> [N=12] [variant ...]

`manifest.patches`, a record's `files` and its `vulnerabilities` are hash maps, and a
process's hash seed is random, so N runs of one command walk them in N orders. The
project is hand-made: PKGS npm packages in node_modules, FILES patched files each, VULNS
advisories a record (two CVEs each), staged as offline records with their blobs. Each
iteration starts from a fresh copy at the same path and runs STEPS in order; a step's
stdout, stderr and exit code are compared across iterations after `norm` (timestamps,
durations). The tree after each step is compared too (path -> sha256).

variants:
  good      every file as its record's beforeHash
  drift     two files of two packages changed on disk before `apply` (each run then has
            four files it must refuse; which is named is the question)
  missing   one package removed from node_modules, one blob removed
Prints one row per variant and step: the number of distinct outputs (1 = deterministic),
and for a step with more than one the first two, as files under <work dir>/diff/.
"""
import hashlib, json, os, re, shutil, subprocess, sys

PKGS, FILES, VULNS = 8, 5, 4
ENV = {
    "PATH": os.environ["PATH"], "HOME": "/nonexistent-home",
    "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "SOCKET_NO_UPDATE_CHECK": "1",
    "NO_COLOR": "1",
}

def gsha(b):
    return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()

def build(root, variant):
    os.makedirs(root)
    deps = {}
    man = {"patches": {}}
    blobs = os.path.join(root, ".socket", "blobs")
    os.makedirs(blobs)
    for p in range(PKGS):
        name = f"hash-order-{chr(ord('a') + p)}{p * 7919 % 97}"
        ver = f"1.{p}.0"
        deps[name] = ver
        pdir = os.path.join(root, "node_modules", name)
        os.makedirs(os.path.join(pdir, "lib"))
        json.dump({"name": name, "version": ver}, open(os.path.join(pdir, "package.json"), "w"))
        files = {}
        for f in range(FILES):
            rel = f"lib/f{f * 31 % 17}-{f}.js"
            before = f"// {name} {rel}\nmodule.exports = {f};\n".encode()
            after = before + b"// patched\n"
            open(os.path.join(pdir, rel), "wb").write(before)
            for b in (before, after):
                open(os.path.join(blobs, gsha(b)), "wb").write(b)
            files[f"package/{rel}"] = {"beforeHash": gsha(before), "afterHash": gsha(after)}
        vulns = {}
        for v in range(VULNS):
            gh = f"GHSA-{p:04d}-{v * 53 % 89:04d}-ho{v:02d}"
            vulns[gh] = {"cves": [f"CVE-2026-{7000 + p * 10 + v}", f"CVE-2025-{9000 + v * 10 + p}"],
                         "summary": f"s{p}{v}", "severity": "high", "description": f"d{p}{v}"}
        man["patches"][f"pkg:npm/{name}@{ver}"] = {
            "uuid": f"{p:08d}-0000-4000-8000-{p:012d}", "purl": f"pkg:npm/{name}@{ver}",
            "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
            "files": files, "vulnerabilities": vulns,
            "description": "row patch", "license": "MIT", "tier": "free"}
    json.dump({"name": "hash-order", "version": "1.0.0", "dependencies": deps},
              open(os.path.join(root, "package.json"), "w"), indent=2)
    json.dump(man, open(os.path.join(root, ".socket", "manifest.json"), "w"), indent=2)
    names = sorted(deps)
    if variant == "drift":
        for name in (names[1], names[5]):
            for f in (1, 3):
                rel = f"lib/f{f * 31 % 17}-{f}.js"
                open(os.path.join(root, "node_modules", name, rel), "ab").write(b"// local edit\n")
    if variant == "missing":
        shutil.rmtree(os.path.join(root, "node_modules", names[2]))
        gone = man["patches"][f"pkg:npm/{names[6]}@{deps[names[6]]}"]["files"]
        os.remove(os.path.join(blobs, sorted(gone.values(), key=lambda i: i["afterHash"])[0]["afterHash"]))

STEPS = [
    ("apply-check-before.json", ["apply", "--check", "--offline", "--json"]),
    ("apply-dry.json", ["apply", "--offline", "--dry-run", "--json"]),
    ("apply.json", ["apply", "--offline", "--json"]),
    ("apply-again.txt", ["apply", "--offline"]),
    ("apply-check.txt", ["apply", "--check", "--offline"]),
    ("list.json", ["list", "--json"]),
    ("list.txt", ["list"]),
    ("vex.json", ["vex", "--offline", "--product", "pkg:npm/hash-order@1.0.0"]),
    ("vex-noverify.json", ["vex", "--offline", "--no-verify", "--product", "pkg:npm/hash-order@1.0.0"]),
    ("rollback-dry.txt", ["rollback", "--offline", "--dry-run", "--yes"]),
    ("rollback.json", ["rollback", "--offline", "--yes", "--json"]),
    ("rollback-again.txt", ["rollback", "--offline", "--yes"]),
]

NORM = [
    (re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z"), "<ts>"),
    (re.compile(r'"(durationMs|duration_ms|elapsedMs)":\s*\d+'), r'"\1": 0'),
    (re.compile(r"\b\d+(\.\d+)?\s?(ms|s)\b"), "<dur>"),
    (re.compile(r"https://openvex\.dev/docs/public/vex-[0-9a-f]{64}"), "<docid>"),
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?=\")(?<!-\d{12})"), "<uuid4>"),
]

def norm(text):
    for rx, to in NORM:
        text = rx.sub(to, text)
    return text

def tree(root):
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            if rel.startswith(os.path.join(".socket", "blobs")):
                out[rel] = "blob"
                continue
            out[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
    return json.dumps(out, sort_keys=True)

def main():
    cli, work = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    variants = sys.argv[4:] or ["good", "drift", "missing"]
    os.makedirs(os.path.join(work, "diff"), exist_ok=True)
    total = bad = 0
    for variant in variants:
        seen = {name: {} for name, _ in STEPS}
        trees = {name: {} for name, _ in STEPS}
        root = os.path.join(work, "proj")
        for i in range(n):
            shutil.rmtree(root, ignore_errors=True)
            build(root, variant)
            for name, argv in STEPS:
                r = subprocess.run([cli, *argv, "--cwd", root], env=ENV, cwd=work,
                                   capture_output=True, text=True, timeout=120)
                key = f"exit {r.returncode}\n--stdout--\n{norm(r.stdout)}\n--stderr--\n{norm(r.stderr)}"
                seen[name].setdefault(key, []).append(i)
                if name.startswith("vex") or name.endswith(".json"):
                    pass
                trees[name].setdefault(tree(root), []).append(i)
        for name, _ in STEPS:
            total += 1
            outs, ts = seen[name], trees[name]
            exits = sorted({k.split("\n", 1)[0] for k in outs})
            flag = "" if len(outs) == 1 and len(ts) == 1 else "   <-- differs"
            print(f"{variant:8} {name:26} outputs {len(outs)}  trees {len(ts)}  {', '.join(exits)}{flag}")
            if flag:
                bad += 1
                for j, k in enumerate(list(outs)[:2]):
                    open(os.path.join(work, "diff", f"{variant}.{name}.{j}"), "w").write(k)
    shutil.rmtree(os.path.join(work, "proj"), ignore_errors=True)
    print(f"{total} step rows, {bad} with more than one output or tree, {n} runs each")

if __name__ == "__main__":
    main()
