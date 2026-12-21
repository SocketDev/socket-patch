#!/usr/bin/env python3
"""hostedfull.py <bench> <cli> <work-root> <tool>...: a hosted scan (and its
undo) on a full disk and on a read-only mount, on the bench's fixtures.

For each tool, `socket-patch-bench serve <tool>/hosted` builds a project and
serves its patch API. A plain scan (w0 -> w1) is the run with room. Then the
scan runs from w0 again with K bytes free, K a page at a time (STEP pages)
until it has matched the run with room three times: the bench's work
directory is a tmpfs holding w0 (DISK=all: the project, HOME and the
caches), or only its `project/` is (DISK=proj). After a run that did not
match, the disk gets room and the same command runs again: it must finish.
`FULL_CMD="rollback --yes --json"` sweeps the undo from w1 instead (only the
tools whose undo needs no registry finish with room; the others are skipped).
`RO=1` runs one row per tool instead of the sweep: the command with the
disk remounted read-only (EROFS for every write). With `FULL_CMD` that is
the command on the pinned project: a preview (`scan --json --dry-run`) or
`vex --product pkg:generic/app@1.0.0`, beside the same command with room.

  = room    as the run with room
  clean     failed, the tree is the start's
  half      failed, something else is left (listed with HALF=1)
  LIES      exit 0 with another tree than the finished one
  +STUCK    the rerun with room does not reach the finished tree
"""
import collections, hashlib, json, os, re, shutil, subprocess, sys, time

BENCH, CLI, ROOT = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
TOOLS = sys.argv[4:]
DISK = os.environ.get("DISK", "all")
STEP = int(os.environ.get("STEP", "1")) * 4096
MAXSTEPS = int(os.environ.get("MAXSTEPS", "200"))
FULL_CMD = os.environ.get("FULL_CMD")
SCALE = os.environ.get("SCALE", "0.02")


def files(top):
    out = {}
    for dp, dn, fn in os.walk(top):
        for n in fn + [d for d in dn if os.path.islink(os.path.join(dp, d))]:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, top)
            if rel.startswith("project/.socket/") and rel.endswith(".lock"):
                continue
            if os.path.islink(p):
                out[rel] = "l:" + os.readlink(p)
            else:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
                out[rel] = f"{os.path.getsize(p)}:{h.hexdigest()[:16]}"
    return out


def diff(a, b):
    return sorted(f"{'+' if k not in a else '-' if k not in b else '~'}{k}" for k in set(a) | set(b) if a.get(k) != b.get(k))


def sh(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    assert r.returncode == 0, (a, r.stderr)
    return r.stdout


def used(d):
    return int(sh("df", "--output=used", "-B1", d).splitlines()[1])


def run(cmd):
    p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=900)
    try:
        e = json.loads(p.stdout)
    except Exception:
        e = None
    return p.returncode, e, p


def brief(rc, e, p):
    if e is None:
        return f"exit {rc} non-json {p.stdout.strip()[:120]!r} stderr {p.stderr.strip()[-260:]!r}"
    if isinstance(e.get("statements"), list):
        return f"exit {rc} vex {len(e['statements'])} statement(s) {sorted({s.get('status') for s in e['statements']})}"
    ev = collections.Counter((v.get("action"), v.get("errorCode") or "") for v in e.get("events", []))
    wn = collections.Counter(w.get("code") for w in e.get("warnings", [])) if isinstance(e.get("warnings"), list) else {}
    err = e.get("error") or {}
    return f"exit {rc} {e.get('status')}" + (f" error `{err.get('code')}`: {str(err.get('message'))[:200]}" if err else "") + f" events={dict(ev)}" + (f" warnings={dict(wn)}" if wn else "")


def fill(mount, src):
    sh("mount", "-t", "tmpfs", "-o", "size=2g", "tmpfs", mount)
    sh("cp", "-a", src + "/.", mount + "/")


for tool in TOOLS:
    d = os.path.join(ROOT, tool)
    subprocess.run(["umount", "-l", d + "/fx"], capture_output=True)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    srv = subprocess.Popen([BENCH, "serve", tool + "/hosted", "--bin", CLI, "--scale", SCALE, "--work-dir", d + "/fx"],
                           stdout=open(d + "/serve.out", "w"), stderr=subprocess.STDOUT)
    mounted = []
    try:
        cmd = None
        for _ in range(600):
            for l in open(d + "/serve.out"):
                if l.startswith("env -i"):
                    cmd = l.strip()
            if cmd or srv.poll() is not None:
                break
            time.sleep(0.2)
        if not cmd:
            print(f"== {tool}: no command: {open(d + '/serve.out').read()[-300:]!r}")
            continue
        work = re.search(r"GIT_CEILING_DIRECTORIES=(\S+)", cmd).group(1)
        sh("cp", "-a", work, d + "/w0")
        rc0, e0, p0 = run(cmd)
        sh("cp", "-a", work, d + "/w1")
        base, goal = d + "/w0", d + "/w1"
        if FULL_CMD:
            cmd = cmd.replace("scan --json", FULL_CMD)
            base, goal = d + "/w1", d + "/wu"
            rc0, e0, p0 = run(cmd)
            sh("cp", "-a", work, goal)
            if rc0 != 0:
                print(f"== {tool}: `{FULL_CMD}` with room: {brief(rc0, e0, p0)}: skipped")
                continue
        fb, fg = files(base), files(goal)
        print(f"\n== {tool} ({DISK}): with room: {brief(rc0, e0, p0)}; wrote {[x for x in diff(fb, fg)][:14]}")
        target = work if DISK == "all" else os.path.join(work, "project")
        src = base if DISK == "all" else os.path.join(base, "project")
        if os.environ.get("RO"):
            # the bench's work dir still holds the last run's tree: the start goes onto the mount
            fill(target, src); mounted.append(target)
            sh("mount", "-o", "remount,ro", target)
            rc, e, p = run(cmd)
            scope = (lambda t: t) if DISK == "all" else (lambda t: {k: v for k, v in t.items() if k.startswith("project/")})
            print(f"  read-only: {brief(rc, e, p)}; tree vs start: {diff(scope(fb), scope(files(work)))[:6] or 'same'}")
            sh("umount", "-l", target); mounted.pop()
            continue
        streak, k, steps, outcomes, findings = 0, int(os.environ.get("START", "0")), 0, collections.Counter(), 0
        while streak < 3 and steps < MAXSTEPS:
            steps += 1
            fill(target, src); mounted.append(target)
            try:
                sh("mount", "-o", f"remount,size={used(target) + k}", target)
                rc, e, p = run(cmd)
                sh("mount", "-o", "remount,size=2147483648", target)
                now = files(work)
                same = rc == rc0 and now == fg
                notes = []
                if same:
                    verdict = "= room"
                elif rc == 0:
                    verdict = "LIES"; notes.append(f"exit 0, tree vs finished: {diff(fg, now)[:12]}")
                elif now == fb:
                    verdict = "clean"
                else:
                    verdict = "half"; notes.append(f"vs start: {diff(fb, now)[:12]}")
                if not same:
                    rc2, e2, p2 = run(cmd)
                    now2 = files(work)
                    if rc2 != rc0 or now2 != fg:
                        verdict += "+STUCK"
                        notes.append(f"the rerun with room: {brief(rc2, e2, p2)}; vs finished: {diff(fg, now2)[:12]}")
                outcomes[f"{verdict}: {brief(rc, e, p)}"[:400]] += 1
                if "LIES" in verdict or "STUCK" in verdict or (verdict == "half" and os.environ.get("HALF")) or os.environ.get("VERBOSE"):
                    findings += "LIES" in verdict or "STUCK" in verdict
                    print(f"  free {k:>8}: {verdict}: {brief(rc, e, p)}")
                    for n in notes:
                        print(f"        !! {n}")
                    if e is not None and os.environ.get("EVENTS"):
                        for v in e.get("events", [])[:6]:
                            print(f"        event {v.get('action')} {v.get('errorCode')} {str(v.get('error') or v.get('reason'))[:300]}")
                        for w in (e.get("warnings") or [])[:6]:
                            print(f"        warning {str(w)[:300]}")
                    print(f"        stderr: {p.stderr.strip()[-300:]!r}")
                streak = streak + 1 if same else 0
            finally:
                subprocess.run(["umount", "-l", target], capture_output=True); mounted.pop()
            k += STEP
        print(f"  {steps} sizes, {k - STEP} bytes free at the last; findings: {findings}")
        for o, cnt in sorted(outcomes.items()):
            print(f"    {cnt:>3} x {o}")
        sys.stdout.flush()
    finally:
        for m in reversed(mounted):
            subprocess.run(["umount", "-l", m], capture_output=True)
        srv.terminate()
        try:
            srv.wait(5)
        except Exception:
            srv.kill()
