#!/usr/bin/env python3
"""twobin.py <bench> <flip.py> <cli-a> <cli-b> <work-root> <base-port> [tool...]

Two builds of the CLI over every hosted bench fixture, row by row. For
each tool one bench server and one flip.py proxy run; each binary starts
every row from the same snapshot and the rows are compared between the
binaries: exit code, the `--json` envelope and the whole work directory
the row leaves (the home directory included).

Rows (from: w0 the pristine fixture, w1 the binary's own first scan):
  s1   w0  plain   scan
  r    w1  plain   scan again
  s2   w1  flip    the old uuid not_found, a replacement on offer
  f    w0  flip    first scan against the replacement
  g    w1  gone    every pin withdrawn, nothing on offer
  n    w1  newer   a newer patch on offer, the old one still granted
  nb   w1  newerb  the same, the newer patch with other digests
  d1   w0  plain   scan --dry-run
  d2   w1  newer   scan --dry-run
  ls   w1  plain   list --json
  rb   w1  plain   rollback --json (no registry is reachable)
  vx   w1  plain   vex --output (the document is compared without its id and times)
  ap   w1  plain   apply --json
  vd   w1  plain   scan --json --mode vendored --dry-run
"""
import filecmp, json, os, re, shutil, signal, subprocess, sys, time

BENCH, FLIP, CLI_A, CLI_B, ROOT = sys.argv[1:6]
PORT = int(sys.argv[6])
TOOLS = sys.argv[7:]
# SCALE (default 0.02) is the bench's fixture scale: 0.02 is one patched
# package per fixture, 0.2 about a dozen.
BINS = [("a", CLI_A), ("b", CLI_B)]

ROWS = [
    ("s1", "w0", "plain", "scan --json"),
    ("r", "w1", "plain", "scan --json"),
    ("s2", "w1", "flip", "scan --json"),
    ("f", "w0", "flip", "scan --json"),
    ("g", "w1", "gone", "scan --json"),
    ("n", "w1", "newer", "scan --json"),
    ("nb", "w1", "newerb", "scan --json"),
    ("d1", "w0", "plain", "scan --json --dry-run"),
    ("d2", "w1", "newer", "scan --json --dry-run"),
    ("ls", "w1", "plain", "list --json"),
    ("rb", "w1", "plain", "rollback --json"),
    ("vx", "w1", "plain", "vex --product pkg:generic/bench-app@1.0.0 --output @VEX@"),
    ("ap", "w1", "plain", "apply --json"),
    ("vd", "w1", "plain", "scan --json --mode vendored --dry-run"),
]


def wait_for(path, needle, tries=200):
    for _ in range(tries):
        try:
            if needle in open(path).read():
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def copytree(src, dst):
    if os.path.lexists(dst):
        shutil.rmtree(dst)
    subprocess.run(["cp", "-a", src, dst], check=True)


def reset(work, snap):
    for name in os.listdir(work):
        p = os.path.join(work, name)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    subprocess.run("cp -a '%s'/. '%s'/" % (snap, work), shell=True, check=True)


def tree_diff(a, b, rel=""):
    """Paths that differ between two trees (content, type or presence)."""
    out = []
    try:
        na, nb = set(os.listdir(a)), set(os.listdir(b))
    except OSError as e:
        return ["%s: %s" % (rel, e)]
    for n in sorted(na | nb):
        pa, pb, r = os.path.join(a, n), os.path.join(b, n), os.path.join(rel, n)
        if n not in na:
            out.append("only b: " + r); continue
        if n not in nb:
            out.append("only a: " + r); continue
        la, lb = os.path.islink(pa), os.path.islink(pb)
        if la or lb:
            if la != lb or os.readlink(pa) != os.readlink(pb):
                out.append("link: " + r)
            continue
        da, db = os.path.isdir(pa), os.path.isdir(pb)
        if da != db:
            out.append("type: " + r); continue
        if da:
            out += tree_diff(pa, pb, r)
        elif not filecmp.cmp(pa, pb, shallow=False):
            out.append("differs: " + r)
    return out


def norm_text(text, d):
    text = text.replace(d, "@D@")
    text = re.sub(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z", "@TIME@", text)
    text = re.sub(r'"(durationMs|elapsedMs|ms)":\s*[0-9.]+', r'"\1": 0', text)
    text = re.sub(r"urn:uuid:[0-9a-f-]{36}", "urn:uuid:@ID@", text)
    return text


def main():
    tools = TOOLS or [l.split()[0][:-7] for l in subprocess.run(
        [BENCH, "list"], capture_output=True, text=True).stdout.splitlines() if "/hosted" in l.split()[0]]
    total = differing = 0
    port = PORT
    for tool in tools:
        d = os.path.join(ROOT, tool)
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(d)
        serve = subprocess.Popen([BENCH, "serve", tool + "/hosted", "--bin", "@CLI@", "--scale", os.environ.get("SCALE", "0.02"),
                                  "--work-dir", os.path.join(d, "fx")],
                                 stdout=open(os.path.join(d, "serve.out"), "w"), stderr=subprocess.STDOUT)
        flip = None
        try:
            if not wait_for(os.path.join(d, "serve.out"), "env -i", 600):
                print("%s: the bench printed no command" % tool); continue
            cmd = [l for l in open(os.path.join(d, "serve.out")).read().splitlines() if l.startswith("env -i")][0]
            api = re.search(r"SOCKET_API_URL=(\S+)", cmd).group(1)
            patch = re.search(r"SOCKET_PATCH_SERVER_URL=(\S+)", cmd).group(1)
            work = re.search(r"GIT_CEILING_DIRECTORIES=(\S+)", cmd).group(1)
            mode = os.path.join(d, "mode")
            open(mode, "w").write("plain\n")
            flip = subprocess.Popen(["python3", FLIP, str(port), str(port + 1), api, patch, mode],
                                    stdout=open(os.path.join(d, "flip.out"), "w"), stderr=subprocess.STDOUT)
            wait_for(os.path.join(d, "flip.out"), "ready", 100)
            cmd = cmd.replace("SOCKET_API_URL=" + api, "SOCKET_API_URL=http://127.0.0.1:%d" % port)
            cmd = cmd.replace("SOCKET_PATCH_SERVER_URL=" + patch, "SOCKET_PATCH_SERVER_URL=http://127.0.0.1:%d" % (port + 1))
            port += 2
            copytree(work, os.path.join(d, "w0"))
            res = {}
            for bname, cli in BINS:
                for row, start, m, host in ROWS:
                    snap = os.path.join(d, "w0" if start == "w0" else "w1-" + bname)
                    reset(work, snap)
                    open(mode, "w").write(m + "\n")
                    vex = os.path.join(d, "%s.vex.json" % row)
                    if os.path.exists(vex):
                        os.remove(vex)
                    c = cmd.replace("@CLI@", cli).replace("scan --json", host.replace("@VEX@", vex))
                    p = subprocess.run(["bash", "-c", c], capture_output=True, timeout=600)
                    out = p.stdout.decode("utf-8", "replace")
                    err = p.stderr.decode("utf-8", "replace")
                    if row == "vx":
                        out = (open(vex).read() if os.path.exists(vex) else "") + out
                    open(os.path.join(d, "%s-%s.out" % (row, bname)), "w").write(out)
                    open(os.path.join(d, "%s-%s.err" % (row, bname)), "w").write(err)
                    left = os.path.join(d, "w-%s-%s" % (row, bname))
                    copytree(work, left)
                    if row == "s1":
                        copytree(work, os.path.join(d, "w1-" + bname))
                    res[(row, bname)] = (p.returncode, norm_text(out, d), norm_text(err, d), left)
            for row, _, _, _ in ROWS:
                a, b = res[(row, "a")], res[(row, "b")]
                total += 1
                why = []
                if a[0] != b[0]:
                    why.append("exit %d/%d" % (a[0], b[0]))
                if a[1] != b[1]:
                    why.append("stdout")
                if a[2] != b[2]:
                    why.append("stderr")
                td = tree_diff(a[3], b[3])
                if td:
                    why.append("tree: " + "; ".join(td[:4]) + (" (+%d)" % (len(td) - 4) if len(td) > 4 else ""))
                if why:
                    differing += 1
                print("%-13s %-3s exit %d | %s" % (tool, row, a[0], ", ".join(why) or "same"), flush=True)
        finally:
            for proc in (flip, serve):
                if proc:
                    proc.send_signal(signal.SIGTERM)
    print("rows: %d, differing: %d" % (total, differing))


main()
