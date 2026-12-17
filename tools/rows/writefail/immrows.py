#!/usr/bin/env python3
"""immrows.py <bench> <cli> <work-root> <tool>...: a hosted scan whose write
of one file fails at the filesystem.

For each bench fixture: a plain scan (w0 -> w1) names the files a scan
changes. Then, once per changed file, from w0 again: the file is made
immutable (`chattr +i`: a write in place, a rename over it and an unlink
all fail with EPERM, for root too) or, for a file the scan creates, its
directory is (no file can be created in it), the scan runs, the flag is
cleared, and the tree is compared with w0 and with w1.

  CLEAN     the run failed and the work directory is w0 byte for byte
  HALF      the run failed and the work directory differs from w0
  LIES      the run exited 0 and the work directory is not w1
  SAME      the run exited 0 and the work directory is w1 (the file was not needed)
"""
import filecmp, json, os, shutil, subprocess, sys, time, re, collections

BENCH, CLI, ROOT = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
TOOLS = sys.argv[4:]
EXTRA = os.environ.get("IMM_ARGS", "").split()
MAXF = int(os.environ.get("IMM_MAX", "12"))


def files(top):
    out = {}
    for dp, dn, fn in os.walk(top):
        for n in fn + [d for d in dn if os.path.islink(os.path.join(dp, d))]:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, top)
            if os.path.islink(p):
                out[rel] = ("l", os.readlink(p))
            else:
                st = os.stat(p)
                out[rel] = ("f", st.st_size, st.st_mode & 0o7777, None)
    return out


def digest(p):
    import hashlib
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def diff(a, b):
    """paths that differ between trees a and b (content, kind or presence)"""
    fa, fb = files(a), files(b)
    out = []
    for rel in sorted(set(fa) | set(fb)):
        x, y = fa.get(rel), fb.get(rel)
        if x is None:
            out.append(("+", rel))
        elif y is None:
            out.append(("-", rel))
        elif x[0] != y[0] or (x[0] == "l" and x != y):
            out.append(("~", rel))
        elif x[0] == "f" and (x[1] != y[1] or digest(os.path.join(a, rel)) != digest(os.path.join(b, rel))):
            out.append(("~", rel))
        elif x[0] == "f" and x[2] != y[2]:
            out.append(("m", rel))
    return out


def unlock(top):
    subprocess.run(["chattr", "-R", "-i", top], capture_output=True)


def reset(work, snap):
    unlock(work)
    for n in os.listdir(work):
        p = os.path.join(work, n)
        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    subprocess.run(["cp", "-a", snap + "/.", work + "/"], check=True)


def scan(cmd, out):
    p = subprocess.run(["bash", "-c", cmd + " " + " ".join(EXTRA)], capture_output=True, timeout=600)
    open(out + ".json", "wb").write(p.stdout)
    open(out + ".err", "wb").write(p.stderr)
    try:
        e = json.loads(p.stdout)
    except Exception:
        e = {}
    return p.returncode, e


def brief(e):
    ev = collections.Counter((v.get("action"), v.get("errorCode") or v.get("reason")) for v in e.get("events", []))
    wn = collections.Counter(w.get("code") for w in e.get("warnings", []))
    err = (e.get("error") or {})
    return f"{e.get('status')} err={err.get('code')} events={dict(ev)} warnings={dict(wn)}"


for tool in TOOLS:
    d = os.path.join(ROOT, tool)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    srv = subprocess.Popen([BENCH, "serve", tool + "/hosted", "--bin", CLI, "--scale", os.environ.get("IMM_SCALE", "0.02"),
                            "--work-dir", d + "/fx"], stdout=open(d + "/serve.out", "w"), stderr=subprocess.STDOUT)
    try:
        cmd = None
        for _ in range(300):
            for l in open(d + "/serve.out"):
                if l.startswith("env -i"):
                    cmd = l.strip()
            if cmd:
                break
            time.sleep(0.2)
        if not cmd:
            print(tool, "no command"); continue
        open(d + "/cmd.sh", "w").write(cmd + "\n")
        work = re.search(r"GIT_CEILING_DIRECTORIES=(\S+)", cmd).group(1)
        subprocess.run(["cp", "-a", work, d + "/w0"], check=True)
        rc, e = scan(cmd, d + "/s1")
        subprocess.run(["cp", "-a", work, d + "/w1"], check=True)
        base, goal = d + "/w0", d + "/w1"
        if os.environ.get("IMM_CMD"):
            cmd = cmd.replace("scan --json", os.environ["IMM_CMD"])
            base, goal = d + "/w1", d + "/wu"
            rc, e = scan(cmd, d + "/u1")
            subprocess.run(["cp", "-a", work, goal], check=True)
        changed = diff(base, goal)
        print(f"== {tool}: plain run exit {rc}, {brief(e)}; changed: {[c for c in changed][:20]}")
        for i, (kind, rel) in enumerate(changed[:MAXF]):
            reset(work, base)
            target = os.path.join(work, rel)
            if kind == "+":
                lock = os.path.dirname(target)
                while not os.path.isdir(lock):
                    lock = os.path.dirname(lock)
                what = "dir " + os.path.relpath(lock, work)
                # the run's own lock file lives in <project>/.socket: let it be made
                os.makedirs(os.path.join(work, "project", ".socket"), exist_ok=True)
            else:
                lock = target
                what = "file"
            r = subprocess.run(["chattr", "+i", lock], capture_output=True)
            if r.returncode:
                print("  chattr failed", lock, r.stderr); continue
            rc, e = scan(cmd, f"{d}/r{i}")
            unlock(work)
            d0, d1 = diff(base, work), diff(goal, work)
            keep = lambda rows: [x for x in rows if not (x[1].startswith("project/.socket/") and x[1].endswith(".lock"))]
            d0, d1 = keep(d0), keep(d1)
            if rc != 0 and not d0:
                verdict = "CLEAN"
            elif rc != 0:
                verdict = "HALF"
            elif not d1:
                verdict = "SAME"
            else:
                verdict = "LIES"
            print(f"  {verdict:5} [{kind}] {rel} ({what} immutable): exit {rc}, {brief(e)}")
            if verdict in ("HALF", "LIES"):
                print(f"        vs start: {d0[:10]}")
                print(f"        vs plain run: {d1[:10]}")
                subprocess.run(["cp", "-a", work, f"{d}/w-r{i}"], check=True)
                err = open(f"{d}/r{i}.err").read().strip().splitlines()
                for l in err[-4:]:
                    print("        stderr:", l[:300])
        reset(work, d + "/w0")
    finally:
        srv.terminate()
        try:
            srv.wait(5)
        except Exception:
            srv.kill()
