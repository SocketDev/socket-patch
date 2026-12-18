#!/usr/bin/env python3
"""realtwo.py <hapi.py> <cli-a> <cli-b> <projects-root> <work-root> <port> <label>... -- <name@version>...

Two builds of the CLI over projects a real npm-family tool locked, against
../hapi.py (a patch API for real npm packages). <projects-root>/<label>/proj
is a project as its tool installed it. For each label and each mode
(vendored, hosted, agent) both binaries run the same steps from the same
copy, and each step is compared between them: exit code, stdout, stderr
and the whole project tree.

  s1    scan --mode <m> --yes --json
  r     the same again
  dry   the same with --dry-run
  ls    list --json
  vx    vex --output (no id, no times)
  s2    the scan again, with a newer patch of the same releases on offer
  undo  vendor --revert (vendored) or rollback (hosted, agent)
  s3    a scan after the undo
"""
import os, re, shutil, signal, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
HAPI, CLI_A, CLI_B, PROJECTS, ROOT = sys.argv[1:6]
PORT = int(sys.argv[6])
rest = sys.argv[7:]
LABELS, PKGS = rest[:rest.index("--")], rest[rest.index("--") + 1:]
BINS = [("a", CLI_A), ("b", CLI_B)]
MODES = os.environ.get("MODES", "vendored hosted agent").split()
API = ["--api-url", "http://127.0.0.1:%d" % PORT, "--api-token", "tok", "--org", "o",
       "--patch-server-url", "http://127.0.0.1:%d" % PORT]


def tree_diff(a, b, rel=""):
    import filecmp
    out = []
    na, nb = set(os.listdir(a)), set(os.listdir(b))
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
            # a record's own write time is not a difference
            try:
                ta, tb = open(pa, encoding="utf-8").read(), open(pb, encoding="utf-8").read()
                # nor is the work directory: pnpm 7 and 8 write a `file:`
                # specifier of a single-project lock as an absolute path
                ta, tb = (t.replace(w, "@W@") if w else t for t, w in ((ta, WORK[0]), (tb, WORK[1])))
                same = TIME.sub("@TIME@", ta) == TIME.sub("@TIME@", tb)
            except (UnicodeDecodeError, OSError):
                same = False
            if not same:
                out.append("differs: " + r)
    return out


TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z")
WORK = ["", ""]  # the two builds' work directories for the row being compared


def canon(text):
    """Order-free form of an output: a JSON envelope with its lists
    sorted, any other text as its sorted lines. The CLI orders some
    lists by a hash map, so two runs of one binary differ in order."""
    import json
    def walk(v):
        if isinstance(v, dict):
            return {k: walk(x) for k, x in sorted(v.items())}
        if isinstance(v, list):
            return sorted((walk(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
        return v
    try:
        return json.dumps(walk(json.loads(text)), sort_keys=True)
    except ValueError:
        return "\n".join(sorted(text.splitlines()))


def norm(text, w):
    text = text.replace(w, "@W@")
    text = re.sub(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z", "@TIME@", text)
    text = re.sub(r"urn:uuid:[0-9a-f-]{36}", "urn:uuid:@ID@", text)
    return text


class Hapi:
    def __init__(self):
        self.proc = None

    def serve(self, seed, log):
        self.stop()
        env = dict(os.environ, HAPI_SEED=str(seed))
        out = log + ".out"
        self.proc = subprocess.Popen(["python3", HAPI, str(PORT), log] + PKGS, env=env,
                                     stdout=open(out, "w"), stderr=subprocess.STDOUT)
        for _ in range(600):
            try:
                if len(open(out).read().splitlines()) >= len(PKGS):
                    break
            except OSError:
                pass
            time.sleep(0.5)
        time.sleep(1)

    def stop(self):
        if self.proc:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait()
            self.proc = None
            time.sleep(0.5)


def env_for(home):
    return {"PATH": os.environ["PATH"], "HOME": home, "CI": "1", "SOCKET_NO_CONFIG": "1",
            "SOCKET_NO_UPDATE_CHECK": "1", "SOCKET_TELEMETRY_DISABLED": "1",
            "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}


def step(cli, args, proj, home):
    p = subprocess.run([cli] + args, cwd=proj, env=env_for(home), capture_output=True, timeout=600)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def main():
    hapi = Hapi()
    total = differing = 0
    try:
        for label in LABELS:
            for mode in MODES:
                res = {}
                ws = {}
                for bname, cli in BINS:
                    w = os.path.join(ROOT, label, mode + "-" + bname)
                    if os.path.exists(w):
                        shutil.rmtree(w)
                    os.makedirs(os.path.join(w, "home"))
                    subprocess.run(["cp", "-a", os.path.join(PROJECTS, label, "proj"), os.path.join(w, "proj")], check=True)
                    ws[bname] = w
                scan = ["scan", "--mode", mode, "--yes", "--json"] + API
                undo = (["vendor", "--revert", "--yes", "--json"] if mode == "vendored"
                        else ["rollback", "--yes", "--json"]) + API
                phases = [
                    (0, [("s1", scan), ("r", scan), ("dry", scan + ["--dry-run"]),
                         ("ls", ["list", "--json"] + API),
                         ("vx", ["vex", "--product", "pkg:npm/real-app@1.0.0", "--output", "@VEX@"] + API)]),
                    (1, [("s2", scan), ("undo", undo), ("s3", scan)]),
                ]
                order = []
                for seed, steps in phases:
                    hapi.serve(seed, os.path.join(ROOT, label, "%s-hapi%d.log" % (mode, seed)))
                    for bname, cli in BINS:
                        w = ws[bname]
                        proj, home = os.path.join(w, "proj"), os.path.join(w, "home")
                        for name, args in steps:
                            vex = os.path.join(w, "vx.vex.json")
                            code, out, err = step(cli, [a.replace("@VEX@", vex) for a in args], proj, home)
                            if name == "vx" and os.path.exists(vex):
                                out = open(vex).read() + out
                            open(os.path.join(w, name + ".out"), "w").write(out)
                            open(os.path.join(w, name + ".err"), "w").write(err)
                            snap = os.path.join(w, "t-" + name)
                            subprocess.run(["cp", "-a", proj, snap], check=True)
                            res[(name, bname)] = (code, norm(out, w), norm(err, w), snap)
                            if (name) not in order:
                                order.append(name)
                for name in order:
                    a, b = res[(name, "a")], res[(name, "b")]
                    total += 1
                    why = []
                    if a[0] != b[0]:
                        why.append("exit %d/%d" % (a[0], b[0]))
                    if canon(a[1]) != canon(b[1]):
                        why.append("stdout")
                    if canon(a[2]) != canon(b[2]):
                        why.append("stderr")
                    WORK[0], WORK[1] = os.path.dirname(a[3]), os.path.dirname(b[3])
                    td = tree_diff(a[3], b[3])
                    if td:
                        why.append("tree: " + "; ".join(td[:4]) + (" (+%d)" % (len(td) - 4) if len(td) > 4 else ""))
                    if why:
                        differing += 1
                    print("%-6s %-8s %-4s exit %d | %s" % (label, mode, name, a[0], ", ".join(why) or "same"), flush=True)
    finally:
        hapi.stop()
    print("rows: %d, differing: %d" % (total, differing))


main()
