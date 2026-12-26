#!/usr/bin/env python3
"""ksweep.py <label> <fresh tree> <remote dir> <mount dir> <pages> -- <cli args...>

A command on a mount whose remote disk has K pages (4 kB) free, K = 0..<pages>.
<remote dir> is a small tmpfs and <mount dir> is the same directory through a
filesystem that reports a failed write at close (sshfs here). Per K: the tree is
copied fresh onto the remote, a filler leaves K pages, the command runs in
<mount dir>/proj, the filler goes, and READER (default none) runs on the remote
copy. Verdicts: `= room` (exit 0, the files of the run with room), `clean`
(failed, the start's files), `half` (failed, other files), `LIES` (exit 0, other
files than the run with room). PRE="<cli args>" runs first, with room.
"""
import hashlib, json, os, re, shutil, subprocess, sys

label, fresh, remote, mnt, pages = sys.argv[1:6]
args = sys.argv[7:]
CLI = os.environ.get("CLI", "/home/user/socket-patch/target/debug/socket-patch")
READER = os.environ.get("READER", "").split()
PRE = os.environ.get("PRE", "").split()
SUB = os.environ.get("SUB", ".")
ENV = dict(os.environ, SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", NO_PROXY="127.0.0.1,localhost")
SKIP = {"node_modules", ".git"} if not os.environ.get("ALL") else {".git"}
VOLATILE = re.compile(os.environ.get("VOLATILE", r"socket-patch\.vendor\.json$|apply\.lock$"))


def digest(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP)
        rel = os.path.relpath(d, root)
        for f in sorted(files):
            p = os.path.join(d, f)
            r = os.path.normpath(os.path.join(rel, f))
            if VOLATILE.search(r):
                continue
            r = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", "<id>", r)
            if os.path.islink(p):
                out[r] = "link"
            else:
                b = open(p, "rb").read()
                out[r] = "%d:%s" % (len(b), hashlib.sha256(b).hexdigest()[:12])
    return out


def reset():
    # Through the mount, never behind it: a FUSE mount caches names and sizes, and a tree
    # swapped on the remote reads as the old one for a while. Only the filler is the remote's.
    filler = os.path.join(remote, "filler")
    if os.path.exists(filler):
        os.remove(filler)
    proj = os.path.join(mnt, "proj")
    if os.path.lexists(proj):
        shutil.rmtree(proj)
    shutil.copytree(fresh, proj, symlinks=True)


def fill(k):
    st = os.statvfs(remote)
    free = st.f_bavail * st.f_frsize
    want = free - k * 4096
    if want > 0:
        with open(os.path.join(remote, "filler"), "wb") as f:
            f.write(b"\0" * want)
    st = os.statvfs(remote)
    return st.f_bavail * st.f_frsize


def cli(argv, cwd):
    return subprocess.run([CLI] + argv, cwd=cwd, env=ENV, capture_output=True, text=True)


def codes(p):
    try:
        j = json.loads(p.stdout)
    except Exception:
        return (p.stderr.strip().splitlines() or [""])[-1][:110]
    ev = [e.get("errorCode") or "" for e in j.get("events", []) if e.get("action") == "failed"]
    code = (j.get("error") or {}).get("code") or ",".join(sorted(set(filter(None, ev))))
    warn = ",".join(sorted(set(w.get("code", "") for w in j.get("warnings", []))))
    return f"{j.get('status')} {code}" + (f" warnings={warn}" if warn else "")


def one(k):
    reset()
    proj_m = os.path.join(mnt, "proj", SUB)
    proj_r = os.path.join(remote, "proj")
    if PRE:
        cli(PRE, proj_m)
    start = digest(proj_r)
    left = fill(k) if k is not None else None
    p = cli(args, proj_m)
    filler = os.path.join(remote, "filler")
    if os.path.exists(filler):
        os.remove(filler)
    got = digest(proj_r)
    rd = cli(READER, os.path.join(proj_r, SUB)) if READER else None
    return p, start, got, rd, left


p, start, done, rd, _ = one(None)
print(f"== {label}: `{' '.join(args)}` with room: exit {p.returncode} {codes(p)}" + (f"; reader exit {rd.returncode}" if rd else ""))
for k in range(int(os.environ.get("FROM", "0")), int(pages) + 1):
    p, start, got, rd, left = one(k)
    if p.returncode == 0:
        verdict = "= room" if got == done else "LIES"
    else:
        verdict = "clean" if got == start else "half"
    if os.environ.get("ERR") and p.returncode: print("      ", [e.get("error","")[:300] for e in json.loads(p.stdout).get("events",[]) if e.get("action")=="failed"] if p.stdout.startswith("{") else p.stderr[-300:])
    line = f"K={k:<3} free={left:<6} exit={p.returncode} {verdict:<6} {codes(p)}"
    if rd:
        line += f" | reader exit={rd.returncode} {codes(rd)}"
    print(line)
    if verdict in ("LIES", "half"):
        for r in sorted(set(got) | set(done)):
            if got.get(r) != done.get(r):
                print(f"      {r}: {got.get(r, 'absent')}  (with room: {done.get(r, 'absent')}; start: {start.get(r, 'absent')})")
        if os.environ.get("RAW"):
            print("      stdout:", p.stdout[-600:].replace("\n", "\n      "))
            print("      stderr:", p.stderr[-600:].replace("\n", "\n      "))
