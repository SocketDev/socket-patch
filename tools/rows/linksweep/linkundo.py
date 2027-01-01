#!/usr/bin/env python3
"""linkundo.py <cli> <bench> <work dir> <scenario>...
The undo side of linksweep.py: the control is scanned first (wet); then one copy of the SCANNED project per
file the scan changed or created, that file moved to .shared/ and linked, and `rollback --json` (and with
AGAIN=1 the scan once more) over it. The rest as in linksweep.py, whose docstring follows.
linksweep.py <cli> <bench> <work dir> <scenario>...
One rule over every tool the bench has: a project file that a hosted scan rewrites or creates is a symbolic
link (its target in .shared/ of the project). For each scenario `socket-patch-bench serve <scenario> --scale
0.02` builds the fixture and serves its patch API; a control run on a copy names the files the scan changes
and creates; then one copy per such file, that file a link, and the printed scan command over it.
Per row: the exit, the envelope's status and codes, whether the link is still a link, whether its target
changed, and every other path the run changed. EXTRA='--mode vendored --yes' appends arguments to the printed
command (the bench serves no vendored artifact, so those rows fail at the download, before any write)."""
import hashlib, json, os, shlex, shutil, signal, subprocess, sys, time
cli, bench, work = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3]); scenarios = sys.argv[4:]
EXTRA = shlex.split(os.environ.get("EXTRA", ""))
def snap(root):
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n); r = os.path.relpath(p, root)
            if os.path.islink(p): out[r] = ("link", os.readlink(p))
            elif os.path.isdir(p): out[r] = ("dir", "")
            else:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
                out[r] = ("file", h.hexdigest())
    return out
def diff(a, b):
    ch = []
    for k in sorted(set(a) | set(b)):
        if a.get(k) != b.get(k):
            if k not in a: ch.append("+" + k)
            elif k not in b: ch.append("-" + k)
            else: ch.append(("~" if a[k][0] == b[k][0] else "T") + k)
    return ch
def run(cmd, proj):
    c = [proj if x == PROJECT else x for x in cmd] + EXTRA
    p = subprocess.run(c, capture_output=True, text=True, timeout=300)
    st = codes = top = None
    try:
        e = json.loads(p.stdout); st = e.get("status"); err = e.get("error")
        top = err.get("code") if isinstance(err, dict) else err
        cs = {}
        def walk(o):
            for x in o.get("events") or []:
                k = (x.get("action"), x.get("errorCode")); cs[k] = cs.get(k, 0) + 1
            for w in o.get("warnings") or []:
                k = ("warning", w.get("code")); cs[k] = cs.get(k, 0) + 1
        walk(e)
        for k in ("vendor", "vendored"):
            if isinstance(e.get(k), dict): walk(e[k])
        codes = ", ".join(f"{a}:{c}x{n}" if c else f"{a}x{n}" for (a, c), n in sorted(cs.items(), key=str))
    except Exception as x:
        codes = "no JSON (%s) stderr: %s" % (x, p.stderr.strip()[-200:])
    return p.returncode, st, top, codes
for sc in scenarios:
    wd = os.path.join(work, sc.replace("/", "-")); os.makedirs(wd)
    srv = subprocess.Popen([bench, "serve", sc, "--bin", cli, "--scale", "0.02", "--work-dir", wd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           env=dict(os.environ, SOCKET_TELEMETRY_DISABLED="1"), start_new_session=True)
    cmd = None; t0 = time.time()
    for line in srv.stdout:
        if line.startswith("env -i"): cmd = shlex.split(line); break
        if time.time() - t0 > 240: break
    if not cmd:
        print(f"## {sc}: the bench printed no command"); srv.kill(); continue
    PROJECT = cmd[cmd.index("--cwd") + 1]; parent = os.path.dirname(PROJECT)
    second = "scan" if os.environ.get("AGAIN") else "rollback"
    undo = [second if x == "scan" else x for x in cmd]
    try:
        ctl = os.path.join(parent, "ctl"); shutil.copytree(PROJECT, ctl, symlinks=True)
        before = snap(ctl); rc, st, top, codes = run(cmd, ctl); after = snap(ctl); ch = diff(before, after)
        targets = [c[1:] for c in ch if c[0] in "~+" and after[c[1:]][0] == "file" and not c[1:].startswith(".socket/") and not c[1:].startswith("vendor/bundle/")]
        u = os.path.join(parent, "ctlundo"); shutil.copytree(ctl, u, symlinks=True)
        rc2, st2, top2, codes2 = run(undo, u); back = diff(before, snap(u))
        print(f"## {sc}\n  the scan: exit {rc} status {st} | {codes}\n  control, {second}: exit {rc2} status {st2} top {top2} | {codes2}\n    against the project before the scan: {' '.join(back) or 'equal'}")
        for i, rel in enumerate(targets):
            v = os.path.join(parent, f"u{i}"); shutil.copytree(ctl, v, symlinks=True)
            sh = os.path.join(v, ".shared"); os.makedirs(sh, exist_ok=True)
            tgt = os.path.join(sh, rel.replace("/", "__")); path = os.path.join(v, rel)
            shutil.move(path, tgt); os.symlink(os.path.relpath(tgt, os.path.dirname(path)), path)
            b = snap(v); rc, st, top, codes = run(undo, v); a = snap(v); ch2 = diff(b, a)
            trel = os.path.relpath(tgt, v)
            link = "still a link" if a.get(rel, ("gone",))[0] == "link" else "REPLACED by %s" % a.get(rel, ("nothing: the link is gone",))[0]
            tchg = "target changed" if a.get(trel) != b.get(trel) else "target as it was"
            others = [c for c in ch2 if c[1:] not in (rel, trel)]
            print(f"  {rel} a link, {second}: exit {rc} status {st} top {top} | {codes}\n    {link}; {tchg}; other changes: {' '.join(others) or '-'}")
    finally:
        os.killpg(srv.pid, signal.SIGTERM)
    sys.stdout.flush()
