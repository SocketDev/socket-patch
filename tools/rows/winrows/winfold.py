#!/usr/bin/env python3
"""winfold.py <work> <bench> <linux cli> <windows exe> <wineprefix> <pm>...: the same hosted bench
project through the same commands by two builds of one commit: the Linux binary, and the
x86_64-pc-windows-gnu binary under Wine. Four copies per tool:
  lin  every step by the Linux binary (the control)
  win  every step by the Windows binary
  wl   the scans by the Windows binary, the later steps by the Linux one (a Windows commit, a Linux CI)
  lw   the scans by the Linux binary, the later steps by the Windows one
After each step the copy is compared with `lin`: exit code, the JSON status, summary and codes,
and a digest of every file (the copy's root in either spelling, ports and timestamps replaced).
Wine 9 aborts when TMPDIR is set and replaces USERPROFILE, so the Windows binary is started by a
batch file that sets USERPROFILE to the fixture's home. Adapted from casefold/cifold.py."""
import hashlib, json, os, re, shutil, signal, subprocess, sys, time
work, bench, cli, exe, prefix = sys.argv[1:6]; pms = sys.argv[6:]
scale = os.environ.get("SCALE", "0.02")
STEPS = [("scan-dry", ["scan", "--mode", "hosted", "--yes", "--json", "--dry-run"], "w"),
         ("scan", ["scan", "--mode", "hosted", "--yes", "--json"], "w"),
         ("scan-again", ["scan", "--mode", "hosted", "--yes", "--json"], "r"),
         ("list", ["list", "--json"], "r"),
         ("vex", ["vex", "--output", "vex.json"], "r"),
         ("check", ["apply", "--check", "--json"], "r"),
         ("rollback-dry", ["rollback", "--json", "--yes", "--dry-run"], "r"),
         ("rollback", ["rollback", "--json", "--yes"], "r")]
WHO = {"lin": ("L", "L"), "win": ("W", "W"), "wl": ("W", "L"), "lw": ("L", "W")}
# WINVENV=1: Python fixtures hold a Linux-layout virtualenv (lib/python3.X/site-packages), which a
# Windows build does not read as one. The `win` copy's environments are moved to the Windows
# layout (Lib/site-packages, a Windows `home` in pyvenv.cfg) and only `lin` and `win` are run.
WINVENV = os.environ.get("WINVENV")
if WINVENV: WHO = {"lin": ("L", "L"), "win": ("W", "W")}
# CHOME=1: the `win` copy's home (the tools' caches and user configuration) is moved to the Wine
# prefix's C: drive while the project stays on Z:, as with a project on D: and a profile on C:.
# Only `lin` and `win` are run, and files under the home are left out of the comparison.
CHOME = os.environ.get("CHOME")
if CHOME: WHO = {"lin": ("L", "L"), "win": ("W", "W")}
def c_home(env, root):
    tag = "-".join(root.rstrip("/").split("/")[-2:])
    unix = f"{prefix}/drive_c/fxhome/{tag}"; win = "C:\\fxhome\\" + tag
    old = env["HOME"]
    # Once per copy: Wine itself writes under the Unix HOME and XDG directories it is started
    # with, and a second move would replace the moved home with those leftovers.
    marker = os.path.join(root, ".chome-moved")
    if not os.path.exists(marker):
        open(marker, "w").close()
        shutil.rmtree(unix, ignore_errors=True); os.makedirs(os.path.dirname(unix), exist_ok=True)
        shutil.copytree(old, unix, symlinks=True); shutil.rmtree(old)
        for d, dirs, files in os.walk(unix):
            for f in files + dirs:
                p = os.path.join(d, f)
                if os.path.islink(p) and os.readlink(p).startswith(old):
                    t = os.readlink(p).replace(old, unix); os.unlink(p); os.symlink(t, p)
    return old, win
def to_windows_venv(root):
    n = 0
    for d, dirs, files in os.walk(root):
        if "pyvenv.cfg" in files and os.path.isdir(os.path.join(d, "lib")):
            for py in sorted(os.listdir(os.path.join(d, "lib"))):
                sp = os.path.join(d, "lib", py, "site-packages")
                if os.path.isdir(sp):
                    os.rename(os.path.join(d, "lib"), os.path.join(d, "lib.old")); os.makedirs(os.path.join(d, "Lib"))
                    os.rename(os.path.join(d, "lib.old", py, "site-packages"), os.path.join(d, "Lib", "site-packages")); shutil.rmtree(os.path.join(d, "lib.old"))
                    cfg = open(os.path.join(d, "pyvenv.cfg")).read()
                    open(os.path.join(d, "pyvenv.cfg"), "w").write(re.sub(r"(?m)^home = .*$", r"home = C:\\Python312", cfg))
                    n += 1; break
            dirs[:] = []
    return n
TS = re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)"); PORT = re.compile(r"(127\.0\.0\.1|localhost):\d+")
UNC = os.environ.get("UNC")  # "<unix dir>=<\\\\server\\share>": the Windows build is given the project by that UNC name
def wpath(p): return "Z:" + p.replace("/", "\\")
def wproj(p):
    if UNC:
        d, share = UNC.split("=", 1)
        if p.startswith(d): return share + p[len(d):].replace("/", "\\")
    return wpath(p)
def spellings(root):
    w = wpath(root); u = wproj(root)
    extra = [] if u == w else [u, "\\\\?\\UNC" + u[1:], u.replace("\\", "\\\\"), ("\\\\?\\UNC" + u[1:]).replace("\\", "\\\\"), u.replace("\\", "/")]
    return extra + [root, "\\\\?\\" + w, w, w.replace("\\", "\\\\"), w.replace("\\", "/"), "//?/" + w.replace("\\", "/")]
def norm_text(s, root):
    for sp in sorted(spellings(root), key=len, reverse=True): s = s.replace(sp, "<FX>")
    s = TS.sub("<ts>", s); s = PORT.sub(r"\1:<port>", s)
    s = re.sub(r"urn:uuid:[0-9a-f-]+", "<urn>", s); s = re.sub(r'"durationMs": ?\d+', '"durationMs":0', s)
    return s
def codes(o, acc):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("code", "status", "type", "action", "reason") and isinstance(v, str): acc.append(f"{k}={v}")
            codes(v, acc)
    elif isinstance(o, list):
        for v in o: codes(v, acc)
def shape(stdout):
    try: d = json.loads(stdout)
    except Exception: return ("not json", len(stdout.splitlines()))
    acc = []; codes(d, acc)
    return (d.get("status"), json.dumps(d.get("summary"), sort_keys=True), tuple(sorted(acc)))
def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            p = os.path.join(d, f); rel = os.path.relpath(p, root)
            rel = re.sub(r"/Lib/site-packages(/|$)", r"/lib/python3.12/site-packages\1", rel)
            if rel.endswith("pyvenv.cfg"): continue
            if CHOME and "/work/home/" in "/" + rel: continue
            if rel.startswith("tmp/") or rel.startswith("run-") or rel == ".chome-moved": continue
            if os.path.islink(p): out[rel] = "link:" + os.readlink(p).replace(root, "<FX>"); continue
            try: b = open(p, "rb").read()
            except OSError: out[rel] = "unreadable"; continue
            for sp in sorted(spellings(root), key=len, reverse=True): b = b.replace(sp.encode(), b"<FX>")
            b = re.sub(rb"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-][\d:]+)", b"<ts>", b)
            b = re.sub(rb"(127\.0\.0\.1|localhost):\d+", rb"\1:<port>", b); b = re.sub(rb"urn:uuid:[0-9a-f-]+", b"<urn>", b)
            out[rel] = hashlib.sha256(b).hexdigest()[:16]
    return out
def run(which, args, env, pr, root):
    if which == "L":
        return subprocess.run([cli, *args, "--cwd", pr], env=env, capture_output=True, text=True, cwd=pr)
    bat = os.path.join(root, "run-win.bat")
    q = lambda a: '"' + a + '"'
    with open(bat, "w", newline="\r\n") as f:
        f.write("@echo off\n")
        if CHOME:
            old, win = c_home(env, root)
            f.write(f"set USERPROFILE={win}\nset HOME={win}\n")
            for k, v in env.items():
                if k not in ("HOME", "USERPROFILE") and v.startswith(old): f.write(f"set {k}={win}{v[len(old):].replace('/', chr(92))}\n")
        else:
            f.write(f"set USERPROFILE={wpath(env['HOME'])}\n")
        f.write(" ".join([q(wpath(exe))] + [q(a) for a in args] + ["--cwd", q(wproj(pr))]) + "\n")
        f.write("exit /b %ERRORLEVEL%\n")
    e = {k: v for k, v in env.items() if k not in ("TMPDIR", "PATH")}
    if CHOME: e = {k: v for k, v in e.items() if k not in ("HOME", "USERPROFILE") and not k.startswith("XDG_")}; e["HOME"] = "/root"
    e.update(PATH="/usr/lib/wine:/usr/bin:/bin", WINEPREFIX=prefix, WINEDEBUG="-all", LC_ALL="C.UTF-8")
    p = subprocess.run(["/usr/lib/wine/wine64", "cmd", "/c", wpath(bat)], env=e, capture_output=True, cwd=pr)
    p.stdout = p.stdout.decode("utf-8", "replace").replace("\r\n", "\n"); p.stderr = p.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
    return p
for pm in pms:
    fx = f"{work}/fx/{pm}"; shutil.rmtree(fx, ignore_errors=True); os.makedirs(fx)
    log = open(f"{work}/fx/{pm}.serve.log", "w")
    srv = subprocess.Popen([bench, "serve", f"{pm}/hosted", "--bin", cli, "--scale", scale, "--work-dir", fx], stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    line = None
    for _ in range(600):
        time.sleep(0.5); t = open(f"{work}/fx/{pm}.serve.log").read().strip().splitlines()
        if t and t[-1].startswith("env -i "): line = t[-1]; break
        if srv.poll() is not None: break
    if not line: print(f"== {pm}: serve failed: {open(f'{work}/fx/{pm}.serve.log').read()[-300:]}", flush=True); continue
    toks = line.split(" "); i = toks.index("-i") + 1; env = {}
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, v = toks[i].split("=", 1); env[k] = v; i += 1
    proj = toks[toks.index("--cwd") + 1]
    roots = {k: f"{work}/{k}/{pm}" for k in WHO}
    for k, r in roots.items():
        shutil.rmtree(r, ignore_errors=True); os.makedirs(os.path.dirname(r), exist_ok=True)
        subprocess.run(["cp", "-a", fx, r], capture_output=True)
        for d, dirs, files in os.walk(r):
            for f in files + dirs:
                p = os.path.join(d, f)
                if os.path.islink(p) and os.readlink(p).startswith(fx):
                    t = os.readlink(p).replace(fx, r); os.unlink(p); os.symlink(t, p)
    if WINVENV: print(f"   ({to_windows_venv(roots['win'])} environment(s) of the win copy moved to the Windows layout)", flush=True)
    extra = os.environ.get("EXTRA")
    if extra:
        for r in roots.values(): exec(extra, {"root": r, "proj": proj.replace(fx, r), "os": os, "shutil": shutil, "pm": pm, "subprocess": subprocess})
    print(f"== {pm}", flush=True)
    for name, args, phase in STEPS:
        res = {}
        for k, r in roots.items():
            e = {kk: vv.replace(fx, r) for kk, vv in env.items()}
            pr = proj.replace(fx, r)
            which = WHO[k][0 if phase == "w" else 1]
            p = run(which, [a if a != "vex.json" else (pr + "/vex.json" if which == "L" else wproj(pr + "/vex.json")) for a in args], e, pr, r)
            out = norm_text(p.stdout, r); err = norm_text(p.stderr, r)
            res[k] = (p.returncode, shape(out), tree(r), "panicked" in err or "overflowed" in err)
            os.makedirs(f"{work}/out/{pm}", exist_ok=True)
            open(f"{work}/out/{pm}/{name}.{k}.out", "w").write(out); open(f"{work}/out/{pm}/{name}.{k}.err", "w").write(err)
        a = res["lin"]; cells = []
        for k in [k for k in ("win", "wl", "lw") if k in res]:
            b = res[k]; diffs = []
            if b[3]: diffs.append("PANIC")
            if a[0] != b[0]: diffs.append(f"exit {b[0]}")
            if a[1] != b[1]: diffs.append("json")
            if a[2] != b[2]: diffs.append("tree: " + ", ".join(sorted(x for x in set(a[2]) | set(b[2]) if a[2].get(x) != b[2].get(x))[:5]))
            cells.append(f"{k}: " + ("same" if not diffs else "DIFFERENT (" + "; ".join(diffs) + ")"))
        print(f"  {name}: lin exit {a[0]} {a[1][0]} | " + " | ".join(cells), flush=True)
    os.killpg(srv.pid, signal.SIGTERM)
