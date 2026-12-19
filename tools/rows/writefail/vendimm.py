#!/usr/bin/env python3
"""vendimm.py <cli> <work-root> <port> <port-newer> <tool>...: vendored mode
with one file's write failing at the filesystem (`chattr +i`).

Tools: npm, pnpm, yarn1, bun (a project on minimist 1.2.5 and ms 2.1.3;
`../hapi.py <port> <log> minimist@1.2.5 ms@2.1.3` serves the patches and
`HAPI_SEED=1 ../hapi.py <port-newer> ...` newer ones) and uv, po (Poetry),
rq (a requirements.txt) on idna 3.6 (`PORTS_PY=<port>,<port-newer>`: two
`../pypi/pyapi.py` stand-ins, the second with `PYAPI_UUID` and
`PYAPI_MARKER` set). Each project is locked and installed by the real tool
(w0).

  scan     w0 -> w1    `scan --mode vendored --yes`
  update   w1 -> w3    the same against the newer patches
  revert   w1 -> w2    `vendor --revert --yes`
  rollback w1 -> w2    `rollback --yes`
  remove   w1 -> w2    `remove <purl> --yes`

Each step runs once plainly, which names the files it changes, then once
per changed file from the same start with that file immutable (a file the
step creates: its nearest existing directory; an artifact directory: one
file of it). The flag is cleared and the tree compared with the start and
with the plain run's end (the installed tree aside: whether its copies
carry the patch is printed).

  CLEAN  the run failed and the tree is the start, byte for byte
  HALF   the run failed and the tree differs from the start
  LIES   the run exited 0 and the tree is not the plain run's end
  SAME   the run exited 0 and the tree is the plain run's end

HALF and LIES are states to read, not findings: an exit-0 run that warns
about what it kept is a LIES row, and `socket-patch.vendor.json` holds a
timestamp. For each: the failed events, `vendor --check`, the tool's
frozen install in a fresh copy, and the same command again with the flag
cleared (does it converge on the plain run's end). The state is kept as
<work-root>/<tool>/<step>-<verdict>-<target>.
ROWS: a comma list of steps to run (default all). ONLY: a substring a
target must hold. Clear the flags (`chattr -R -i <work-root>`) before
deleting a work directory.
"""
import hashlib, json, os, shutil, subprocess, sys

CLI, ROOT, NPORT, NPORT2 = sys.argv[1], os.path.abspath(sys.argv[2]), sys.argv[3], sys.argv[4]
TOOLS = sys.argv[5:]
STEPS = os.environ.get("ROWS", "scan,update,revert,rollback,remove").split(",")
ONLY = os.environ.get("ONLY", "")
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", CI="1")


def api(port):
    o = f"http://127.0.0.1:{port}"
    return ["--api-url", o, "--api-token", "tok", "--org", "o", "--patch-server-url", o]


def sh(cmd, cwd, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env or ENV, shell=isinstance(cmd, str), capture_output=True, text=True)


PY = ("uv", "po", "rq")
PYPORT, PYPORT2 = (os.environ.get("PORTS_PY") or "0,0").split(",")
ENV["POETRY_VIRTUALENVS_IN_PROJECT"] = "true"


def first(tool, w):
    c = {"npm": f"npm install --no-audit --no-fund --cache {w}-cache",
         "pnpm": f"pnpm install --store-dir {w}-store",
         "yarn1": f"yarn install --cache-folder {w}-cache",
         "bun": f"BUN_INSTALL_CACHE_DIR={w}-cache bun install",
         "uv": "uv lock -q && uv sync -q",
         "po": "poetry lock -q && poetry install -q --no-root",
         "rq": "uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt"}[tool]
    return sh(c, w)


def frozen(tool, w):
    c = {"npm": f"npm ci --no-audit --no-fund --cache {w}-cache",
         "pnpm": f"pnpm install --frozen-lockfile --store-dir {w}-store",
         "yarn1": f"yarn install --frozen-lockfile --cache-folder {w}-cache",
         "bun": f"BUN_INSTALL_CACHE_DIR={w}-cache bun install --frozen-lockfile",
         "uv": "uv lock --check -q && uv sync -q --locked",
         "po": "poetry check --lock -q && poetry install -q --no-root",
         "rq": "uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt"}[tool]
    return sh(c, w)


def tree(top):
    out = {}
    for dp, dn, fn in os.walk(top):
        if dp == top:
            dn[:] = [d for d in dn if d not in ("node_modules", ".git", ".venv")]
        for n in fn + [d for d in dn if os.path.islink(os.path.join(dp, d))]:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, top)
            if os.path.islink(p):
                out[rel] = "l:" + os.readlink(p)
            else:
                out[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()
        for d in dn:
            p = os.path.join(dp, d)
            if not os.path.islink(p) and not os.listdir(p):
                out[os.path.relpath(p, top) + "/"] = "emptydir"
    return out


def diff(a, b):
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))


def patched(top):
    import glob
    if os.path.isdir(os.path.join(top, ".venv")) or not os.path.exists(os.path.join(top, "package.json")):
        hits = glob.glob(os.path.join(top, ".venv/lib/python*/site-packages/idna/core.py"))
        if not hits:
            return "idna:absent"
        return "idna:" + ("patched" if "socket-patched" in open(hits[0]).read()[-200:] else "plain")
    out = []
    for pkg in ("minimist", "ms"):
        p = os.path.join(top, "node_modules", pkg, "index.js")
        try:
            head = open(p).readline()
        except OSError:
            out.append(pkg + ":absent"); continue
        out.append(pkg + (":patched" if "socket-patched" in head else ":plain"))
    return " ".join(out)


def copy(a, b):
    clear(b)
    shutil.rmtree(b, ignore_errors=True)
    subprocess.run(["cp", "-a", a, b], check=True)


def clear(w):
    if os.path.exists(w):
        subprocess.run(["chattr", "-R", "-i", w], capture_output=True)


def run(w, args, port):
    r = subprocess.run([CLI] + args + ["--json"] + api(port), cwd=w, env=ENV, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def summ(out, err):
    try:
        e = json.loads(out)
    except Exception:
        return "not json: " + (out.strip() or err.strip())[:300].replace("\n", " | ")
    bits = [str(e.get("status"))]
    s = {k: v for k, v in (e.get("summary") or {}).items() if v not in (0, [], None)}
    if s:
        bits.append(json.dumps(s))
    if e.get("error"):
        er = e["error"]
        bits.append("error " + (json.dumps(er)[:260] if not isinstance(er, str) else er[:260]))
    seen = []
    for ev in e.get("events", []):
        t = (ev.get("action"), (ev.get("purl") or "").replace("pkg:npm/", ""), ev.get("errorCode"))
        if t not in seen and ev.get("errorCode") not in ("vendor_prebuilt_downloaded",):
            seen.append(t)
    bits += ["%s %s %s" % t for t in seen[:8]]
    for wn in (e.get("warnings") or [])[:4]:
        bits.append("W " + str(wn.get("code")))
    return "; ".join(bits)


def detail(out, code):
    try:
        e = json.loads(out)
    except Exception:
        return ""
    for ev in e.get("events", []):
        if ev.get("errorCode") == code:
            return (ev.get("reason") or ev.get("error") or ev.get("message") or "")[:400]
    return ""


def target_of(start_dir, rel):
    """the path to make immutable so that changing `rel` fails"""
    rel = rel.rstrip("/")
    p = os.path.join(start_dir, rel)
    if os.path.lexists(p):
        return rel
    while rel:
        rel = os.path.dirname(rel)
        if os.path.isdir(os.path.join(start_dir, rel)):
            return rel or "."
    return "."


def collapse(paths):
    """one representative per artifact directory"""
    out, seen = [], set()
    for p in paths:
        parts = p.split("/")
        if parts[:2] == [".socket", "vendor"] and len(parts) > 4:
            key = "/".join(parts[:4])
            if key in seen:
                continue
            seen.add(key)
        out.append(p)
    return out


def rows(tool, name, start, args, port, wr):
    plain = f"{wr}/{name}-plain"
    copy(start, plain)
    code, out, err = run(plain, args, port)
    t0, t1 = tree(start), tree(plain)
    changed = diff(t0, t1)
    print(f"  == {tool} {name}: plain exit {code}; {summ(out, err)}; changes {len(changed)} paths; installed: {patched(plain)}")
    for c in collapse(changed):
        print(f"       {'+' if c not in t0 else '-' if c not in t1 else '~'} {c}")
    targets = []
    for c in collapse(changed):
        t = target_of(start, c)
        if t not in targets:
            targets.append(t)
    for t in targets:
        if ONLY and ONLY not in t:
            continue
        w = f"{wr}/{name}-imm"
        copy(start, w)
        subprocess.run(["chattr", "+i", os.path.join(w, t)], check=True)
        code, out, err = run(w, args, port)
        clear(w)
        tw = tree(w)
        d0, d1 = diff(t0, tw), diff(t1, tw)
        verdict = ("CLEAN" if not d0 else "HALF") if code != 0 else ("SAME" if not d1 else "LIES")
        print(f"    [{verdict}] immutable {t}: exit {code}; {summ(out, err)}; installed: {patched(w)}")
        if verdict in ("HALF", "LIES"):
            for c in collapse(d0)[:12]:
                print(f"         vs start {'+' if c not in t0 else '-' if c not in tw else '~'} {c}")
            if verdict == "LIES":
                for c in collapse(d1)[:12]:
                    print(f"         vs plain end {'+' if c not in t1 else '-' if c not in tw else '~'} {c}")
            try:
                e = json.loads(out)
                for ev in e.get("events", []):
                    if ev.get("errorCode") and ev.get("action") in ("failed", "skipped", "error"):
                        print("         event:", ev.get("action"), ev.get("errorCode"), (ev.get("reason") or ev.get("error") or ev.get("message") or "")[:300])
                if e.get("error"):
                    print("         error:", json.dumps(e["error"])[:400])
            except Exception:
                print("         stderr:", err.strip()[:400].replace("\n", " | "))
            keep = f"{wr}/{name}-{verdict}-{t.replace('/', '_')}"
            copy(w, keep)
            c2, o2, e2 = run(w, ["vendor", "--check"], port)
            print(f"         vendor --check: exit {c2}; {summ(o2, e2)}")
            fz = f"{wr}/fz"
            shutil.rmtree(fz, ignore_errors=True)
            subprocess.run(f"mkdir {fz} && tar cf - --exclude=./node_modules --exclude=./.venv . | (cd {fz} && tar xf -)", cwd=w, shell=True)
            r = frozen(tool, fz)
            print(f"         frozen install in a fresh copy: exit {r.returncode}; {patched(fz)}  {(r.stderr.strip().splitlines() or [''])[-1][:160] if r.returncode else ''}")
            c3, o3, e3 = run(w, args, port)
            tw3 = tree(w)
            print(f"         the command again, flag cleared: exit {c3}; {summ(o3, e3)}; tree {'is the plain end' if not diff(t1, tw3) else 'differs from the plain end in ' + ', '.join(collapse(diff(t1, tw3))[:6])}")
    return plain


for tool in TOOLS:
    wr = f"{ROOT}/{tool}"
    clear(wr)
    shutil.rmtree(wr, ignore_errors=True)
    os.makedirs(f"{wr}/w0")
    py = tool in PY
    if tool == "rq":
        open(f"{wr}/w0/requirements.txt", "w").write("idna==3.6\n")
    elif py:
        open(f"{wr}/w0/pyproject.toml", "w").write('[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6"]\n'
                                                   + ('\n[tool.poetry]\npackage-mode = false\n' if tool == "po" else ''))
    else:
        json.dump({"name": "app", "version": "1.0.0", "private": True, "dependencies": {"minimist": "1.2.5", "ms": "2.1.3"}},
                  open(f"{wr}/w0/package.json", "w"))
    PORT, PORT2 = (PYPORT, PYPORT2) if py else (NPORT, NPORT2)
    purl = "pkg:pypi/idna@3.6" if py else "pkg:npm/minimist@1.2.5"
    r = first(tool, f"{wr}/w0")
    print(f"=== {tool}: first install exit {r.returncode} {r.stderr.strip()[-200:] if r.returncode else ''}")
    w1 = f"{wr}/scan-plain"
    if "scan" in STEPS:
        rows(tool, "scan", f"{wr}/w0", ["scan", "--mode", "vendored", "--yes"], PORT, wr)
    else:
        copy(f"{wr}/w0", w1)
        run(w1, ["scan", "--mode", "vendored", "--yes"], PORT)
    if "update" in STEPS:
        rows(tool, "update", w1, ["scan", "--mode", "vendored", "--yes"], PORT2, wr)
    if "revert" in STEPS:
        rows(tool, "revert", w1, ["vendor", "--revert", "--yes"], PORT, wr)
    if "rollback" in STEPS:
        rows(tool, "rollback", w1, ["rollback", "--yes"], PORT, wr)
    if "remove" in STEPS:
        rows(tool, "remove", w1, ["remove", purl, "--yes"], PORT, wr)
