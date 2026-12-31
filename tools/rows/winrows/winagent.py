#!/usr/bin/env python3
"""winagent.py <work> <linux cli> <windows exe> <wineprefix> <stage.py>: agent mode by two builds
of one commit (the Linux binary; the x86_64-pc-windows-gnu binary under Wine), on real installs
laid by the tools on Linux: an npm workspace (<work>/seed: a scoped package, a nested file, the
same package hoisted and nested in a member) and a Composer project (<work>/cseed).
Records are staged with stage.py; `apply --offline` runs by the writer, then `apply --check`,
`vex`, `list` and `rollback --offline` by the reader. Printed per (project, writer, reader): the
exit codes and JSON status, which files are patched after apply and after rollback, the VEX
statuses, and whether .socket/ after the writer's apply equals the Linux writer's."""
import hashlib, json, os, re, shutil, subprocess, sys
work, cli, exe, prefix, stage = sys.argv[1:6]
ENV = {"SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1"}
UNC = os.environ.get("UNC")  # "<unix dir>=<\\\\server\\share>": the Windows build reaches the project by that UNC name
def wpath(p): return "Z:" + p.replace("/", "\\")
def wproj(p):
    if UNC:
        d, share = UNC.split("=", 1)
        if p.startswith(d): return share + p[len(d):].replace("/", "\\")
    return wpath(p)
def run(which, args, pr):
    if which == "lin":
        e = dict(ENV, HOME="/root", PATH="/usr/bin:/bin")
        return subprocess.run([cli, *args, "--cwd", pr], env=e, capture_output=True, text=True, cwd="/")
    bat = os.path.join(work, "run-win.bat"); q = lambda a: '"' + a + '"'
    with open(bat, "w", newline="\r\n") as f:
        f.write("@echo off\n" + " ".join([q(wpath(exe))] + [q(a) for a in args] + ["--cwd", q(wproj(pr))]) + "\nexit /b %ERRORLEVEL%\n")
    e = dict(ENV, HOME="/root", PATH="/usr/lib/wine:/usr/bin:/bin", WINEPREFIX=prefix, WINEDEBUG="-all", LC_ALL="C.UTF-8")
    p = subprocess.run(["/usr/lib/wine/wine64", "cmd", "/c", wpath(bat)], env=e, capture_output=True, cwd="/")
    p.stdout = p.stdout.decode("utf-8", "replace").replace("\r\n", "\n"); p.stderr = p.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
    return p
def sha(p):
    try: return hashlib.sha256(open(p, "rb").read()).hexdigest()[:12]
    except OSError: return "missing"
def tree(root, sub):
    out = {}
    for d, dirs, files in os.walk(os.path.join(root, sub)):
        dirs.sort()
        for f in files:
            p = os.path.join(d, f); b = open(p, "rb").read()
            b = re.sub(rb"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", b"<ts>", b)
            out[os.path.relpath(p, root)] = hashlib.sha256(b).hexdigest()[:12]
    return out
def js(s):
    try: d = json.loads(s)
    except Exception: return "NOT-JSON"
    ev = d.get("events") or []
    return "%s[%s]" % (d.get("status"), ";".join(sorted("%s %s" % (e.get("action"), e.get("errorCode") or "") for e in ev)))
PROJECTS = {
 "npm": ("seed", [("a0000000-1111-4111-8111-000000000001", "pkg:npm/left-pad@1.3.0", "package/index.js", "node_modules/left-pad/index.js"),
                  ("a0000000-1111-4111-8111-000000000002", "pkg:npm/left-pad@1.2.0", "package/index.js", "packages/b/node_modules/left-pad/index.js"),
                  ("a0000000-1111-4111-8111-000000000003", "pkg:npm/semver@7.6.3", "package/classes/semver.js", "node_modules/semver/classes/semver.js"),
                  ("a0000000-1111-4111-8111-000000000004", "pkg:npm/@sindresorhus/is@4.6.0", "package/dist/index.js", "node_modules/@sindresorhus/is/dist/index.js"),
                  ("a0000000-1111-4111-8111-000000000005", "pkg:npm/ms@2.1.3", "package/index.js", "node_modules/ms/index.js")]),
 "pnpm": ("pseed", [("a0000000-1111-4111-8111-000000000007", "pkg:npm/left-pad@1.3.0", "package/index.js", "node_modules/.pnpm/left-pad@1.3.0/node_modules/left-pad/index.js"),
                    ("a0000000-1111-4111-8111-000000000008", "pkg:npm/semver@7.6.3", "package/classes/semver.js", "node_modules/.pnpm/semver@7.6.3/node_modules/semver/classes/semver.js")]),
 "composer": ("cseed", [("a0000000-1111-4111-8111-000000000006", "pkg:composer/psr/log@3.0.2", "src/LoggerInterface.php", "vendor/psr/log/src/LoggerInterface.php")]),
}
only = os.environ.get("PROJECTS")
CMDS = [("check", ["apply", "--check", "--offline", "--json"]), ("vex", ["vex", "--json", "--output", "VEXOUT", "--product", "pkg:generic/app@1"]),
        ("list", ["list", "--json"]), ("rollback", ["rollback", "--offline", "--json"])]
EXTRA = os.environ.get("EXTRA")
for name, (seed, recs) in PROJECTS.items():
    if only and name not in only.split(","): continue
    base = {}
    for writer in ("lin", "win"):
        for reader in ("lin", "win"):
            D = f"{work}/{name}/{writer}-{reader}"; shutil.rmtree(D, ignore_errors=True); os.makedirs(os.path.dirname(D), exist_ok=True)
            subprocess.run(["cp", "-a", f"{work}/{seed}", D], check=True)
            if EXTRA: exec(EXTRA, {"D": D, "os": os, "subprocess": subprocess, "name": name, "recs": recs})
            before = {r[3]: sha(os.path.join(D, r[3])) for r in recs}
            subprocess.run([sys.executable, stage, D] + [f"{u}={purl}={key}={os.path.join(D, f)}=\\n// socket-patched\\n" for u, purl, key, f in recs], check=True, capture_output=True)
            p = run(writer, ["apply", "--offline", "--json"], D)
            cells = [f"apply={p.returncode} {js(p.stdout)}" + (" PANIC" if "panicked" in p.stderr else "")]
            open(f"{work}/{name}.{writer}-{reader}.apply.out", "w").write(p.stdout + "\n--- stderr\n" + p.stderr)
            patched = sum(1 for f in before if sha(os.path.join(D, f)) != before[f]); cells.append(f"patched={patched}/{len(recs)}")
            t = tree(D, ".socket")
            if writer == "lin" and reader == "lin": base = t
            cells.append(".socket " + ("same" if t == base else "DIFFERS: " + ",".join(sorted(k for k in set(t) | set(base) if t.get(k) != base.get(k))[:4])))
            for label, args in CMDS:
                p = run(reader, [(D + "/vex.json" if reader == "lin" else wproj(D) + "\\vex.json") if a == "VEXOUT" else a for a in args], D)
                open(f"{work}/{name}.{writer}-{reader}.{label}.out", "w").write(p.stdout + "\n--- stderr\n" + p.stderr)
                c = f"{label}={p.returncode} {js(p.stdout)}" + (" PANIC" if "panicked" in p.stderr else "")
                if label == "vex":
                    try: c = f"vex={p.returncode} " + ",".join(sorted(set(s.get("status", "?") for s in json.load(open(D + "/vex.json")).get("statements", [])))) + f"x{len(json.load(open(D + '/vex.json')).get('statements', []))}"
                    except Exception: c = f"vex={p.returncode} no-document"
                cells.append(c)
            left = sum(1 for f in before if sha(os.path.join(D, f)) != before[f]); cells.append(f"patched_after_undo={left}")
            print(f"{name:9s}{writer} applies, {reader} reads: " + " | ".join(cells), flush=True)
