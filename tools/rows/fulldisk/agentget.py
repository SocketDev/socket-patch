#!/usr/bin/env python3
"""agentget.py <cli> <work-root>: the commands that fetch a patch, on a full disk.

A stand-in patch API (batch, view with inline blobs) and a hand-made npm
project with one installed package of three files. Each command of ROWS
runs with K bytes free on a tmpfs, K a page at a time (STEP pages) until it
has matched the run with room three times. After a run that did not match,
the disk gets room and the same command runs again: it must finish.

  DISK=proj   the project on the small disk (default)
  DISK=all    the project, HOME and TMPDIR on it
  ROWS        `;` between rows; a row is `<pre> => <command>` or `<command>`
              (`{UUID}` is the patch). Default: see ROWS below.

Verdicts per size: `= room` (as the run with room), `clean` (failed, the
tree is the start's), `half` (failed, something else: listed), `LIES`
(exit 0 with another tree than the finished one), `STUCK` (the rerun with
room does not reach the finished tree).
"""
import base64, hashlib, json, os, shutil, subprocess, sys, threading, collections
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLI, ROOT = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
DISK = os.environ.get("DISK", "proj")
STEP = int(os.environ.get("STEP", "1")) * 4096
MAXSTEPS = int(os.environ.get("MAXSTEPS", "160"))
VERBOSE = os.environ.get("VERBOSE")
ORG, UUID, NAME = "o", "11111111-1111-4111-8111-111111111111", "covgap-pkg"
PURL = f"pkg:npm/{NAME}@1.0.0"


def gsha(b):
    return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()


BIG = b"".join(b"// line %06d of a larger module\n" % i for i in range(1500))  # ~48 kB
FILES = {
    "index.js": (b"module.exports = 'vulnerable';\n", b"module.exports = 'patched';\n"),
    "lib/big.js": (BIG, BIG.replace(b"line 000700", b"LINE 000700 patched")),
    "lib/c.js": (b"exports.c = 1;\n", b"exports.c = 2; // patched\n"),
}
VIEW = {
    "uuid": UUID, "purl": PURL, "publishedAt": "2024-01-01T00:00:00Z",
    "files": {f"package/{k}": {"beforeHash": gsha(b), "afterHash": gsha(a),
                               "blobContent": base64.b64encode(a).decode(),
                               "beforeBlobContent": base64.b64encode(b).decode()} for k, (b, a) in FILES.items()},
    "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "full-disk row", "license": "MIT", "tier": "free",
}
LOG = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        LOG.append("GET " + self.path)
        p = self.path.split("?")[0]
        if p.endswith(f"/patches/view/{UUID}"):
            return self._send(200, json.dumps(VIEW).encode())
        if "/patches/blob/" in p:
            want = p.rsplit("/", 1)[1]
            for b, a in FILES.values():
                for x in (b, a):
                    if gsha(x) == want:
                        self.send_response(200); self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(x))); self.end_headers(); self.wfile.write(x)
                        return
        if "/patches/by-package/" in p:
            hit = {k: VIEW[k] for k in ("uuid", "purl", "publishedAt", "description", "license", "tier", "vulnerabilities")}
            return self._send(200, json.dumps({"patches": [hit], "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        LOG.append("POST " + self.path)
        if self.path.split("?")[0].endswith("/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": PURL, "patches": [{"uuid": UUID, "purl": PURL, "tier": "free", "cveIds": ["CVE-2026-0001"],
                                              "ghsaIds": ["GHSA-aaaa-bbbb-cccc"], "severity": "high", "title": "row"}]}] if PURL in asked else []
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
API = ["--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "tok", "--org", ORG]


def make_project(top):
    proj = os.path.join(top, "proj")
    os.makedirs(os.path.join(proj, "node_modules", NAME, "lib"))
    os.makedirs(os.path.join(top, "home"))
    os.makedirs(os.path.join(top, "tmp"))
    open(os.path.join(proj, "package.json"), "w").write(
        '{ "name": "consumer", "version": "0.0.0", "dependencies": { "%s": "1.0.0" } }\n' % NAME)
    open(os.path.join(proj, "package-lock.json"), "w").write(json.dumps({
        "name": "consumer", "version": "0.0.0", "lockfileVersion": 3, "requires": True,
        "packages": {"": {"name": "consumer", "version": "0.0.0", "dependencies": {NAME: "1.0.0"}},
                     f"node_modules/{NAME}": {"version": "1.0.0", "resolved": f"https://registry.npmjs.org/{NAME}/-/{NAME}-1.0.0.tgz",
                                              "integrity": "sha512-UPSTREAMupstream=="}}}, indent=2) + "\n")
    pkg = os.path.join(proj, "node_modules", NAME)
    open(os.path.join(pkg, "package.json"), "w").write('{ "name": "%s", "version": "1.0.0", "main": "index.js" }\n' % NAME)
    for k, (b, _a) in FILES.items():
        open(os.path.join(pkg, k), "wb").write(b)
    return proj


def run(top, line):
    args = [a.replace("{UUID}", UUID) for a in line.split()]
    env = {"PATH": os.environ["PATH"], "HOME": os.path.join(top, "home"), "TMPDIR": os.path.join(top, "tmp"),
           "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1",
           "NO_PROXY": "127.0.0.1,localhost", "GIT_CEILING_DIRECTORIES": top}
    p = subprocess.run([CLI] + args + API, cwd=os.path.join(top, "proj"), env=env, capture_output=True, text=True, timeout=300)
    return p


def snap(top):
    """rel -> digest for the project (and HOME, TMPDIR with DISK=all); the lock file and timestamps masked"""
    out = {}
    roots = ["proj"] + (["home", "tmp"] if DISK == "all" else [])
    for r in roots:
        for dp, dn, fn in os.walk(os.path.join(top, r)):
            for n in fn:
                p = os.path.join(dp, n)
                rel = os.path.relpath(p, top)
                if rel.endswith(".socket/apply.lock") or rel.startswith("home/.npm/") or rel.startswith("tmp/node-compile-cache/"):
                    continue  # the lock file; what the `npm` child of a run writes (its logs, node's compile cache)
                if os.path.islink(p):
                    out[rel] = "link:" + os.readlink(p)
                    continue
                b = open(p, "rb").read()
                if rel.endswith("manifest.json") or rel.endswith("state.json"):
                    try:
                        j = json.loads(b)
                        def mask(x):
                            if isinstance(x, dict):
                                return {k: ("<t>" if k in ("exportedAt", "appliedAt", "updatedAt", "createdAt", "vendoredAt") else mask(v)) for k, v in x.items()}
                            if isinstance(x, list):
                                return [mask(v) for v in x]
                            return x
                        b = json.dumps(mask(j), sort_keys=True).encode()
                    except Exception:
                        b = b"UNPARSEABLE:" + b
                out[rel] = f"{len(b)}:{hashlib.sha256(b).hexdigest()[:16]}" + (":UNPARSEABLE" if b.startswith(b"UNPARSEABLE:") else "")
            for n in dn:
                p = os.path.join(dp, n)
                rel = os.path.relpath(p, top)
                if not os.listdir(p) and not rel.startswith(("home/.npm", "tmp/node-compile-cache")):
                    out[rel + "/"] = "emptydir"
    return out


def diff(a, b):
    return sorted(f"{'+' if k not in a else '-' if k not in b else '~'}{k}" for k in set(a) | set(b) if a.get(k) != b.get(k))


def brief(p):
    try:
        e = json.loads(p.stdout)
    except Exception:
        return f"non-json stdout {p.stdout.strip()[:160]!r} stderr {p.stderr.strip()[-300:]!r}"
    ev = collections.Counter((v.get("action"), v.get("errorCode") or "") for v in e.get("events", []))
    wn = [w.get("code") for w in e.get("warnings", [])] if isinstance(e.get("warnings"), list) else []
    err = e.get("error") or {}
    return f"{e.get('status')}" + (f" error `{err.get('code')}`: {str(err.get('message'))[:260]}" if err else "") + f" events={dict(ev)}" + (f" warnings={wn}" if wn else "")


def prestep(top, p):
    """a command with room, or `!rm-blobs` (the blob store emptied), `!rm-after` (the patched blobs deleted)"""
    blobs = os.path.join(top, "proj", ".socket", "blobs")
    if p == "!rm-blobs":
        for n in os.listdir(blobs):
            os.remove(os.path.join(blobs, n))
        return
    if p == "!rm-after":
        for _b, a in FILES.values():
            os.remove(os.path.join(blobs, gsha(a)))
        return
    r = run(top, p)
    assert r.returncode == 0, (p, r.stdout, r.stderr)


def sh(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    assert r.returncode == 0, (a, r.stderr)
    return r.stdout


def used(d):
    return int(sh("df", "--output=used", "-B1", d).splitlines()[1])


ROWS = os.environ.get("ROWS", "get {UUID} --mode agent --yes --json;"
                              "get {UUID} --mode agent --save-only --yes --json;"
                              "scan --mode agent --yes --json;"
                              "get {UUID} --mode agent --save-only --yes --json => apply --json;"
                              "get {UUID} --mode agent --yes --json => rollback --yes --json;"
                              "get {UUID} --mode agent --yes --json => remove " + PURL + " --yes --json;"
                              "get {UUID} --mode agent --save-only --yes --json && !rm-after => repair --json;"
                              "get {UUID} --mode agent --save-only --yes --json && !rm-after => apply --json;"
                              "get {UUID} --mode agent --yes --json && !rm-blobs => rollback --yes --json;"
                              "get {UUID} --mode agent --yes --json => get {UUID} --mode agent --yes --json;"
                              "get {UUID} --mode agent --yes --json => scan --mode agent --yes --json")

shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT)
for n, row in enumerate(r.strip() for r in ROWS.split(";") if r.strip()):
    pre, _, cmd = row.rpartition("=>")
    pre, cmd = [p.strip() for p in pre.split("&&") if p.strip()], cmd.strip()
    # the control, with room
    ctop = os.path.join(ROOT, f"r{n}-control")
    make_project(ctop)
    for p in pre:
        prestep(ctop, p)
    before = snap(ctop)
    c = run(ctop, cmd)
    done = snap(ctop)
    print(f"\n######## `{cmd}`" + (f" after `{' && '.join(pre)}`" if pre else "") + f" on a full disk ({DISK}); with room: exit {c.returncode} {brief(c)}")
    print(f"    the run with room wrote: {diff(before, done)}")
    streak, k, steps, outcomes, findings = 0, int(os.environ.get("START", "0")), 0, collections.Counter(), 0
    while streak < 3 and steps < MAXSTEPS:
        steps += 1
        top = os.path.join(ROOT, f"r{n}-disk")
        os.makedirs(top, exist_ok=True)
        sh("mount", "-t", "tmpfs", "-o", "size=512m", "tmpfs", top)
        try:
            make_project(top)
            for p in pre:
                prestep(top, p)
            start = snap(top)
            assert start == before, diff(before, start)
            mount = top
            if DISK == "proj":
                # only the project on the small disk: a second tmpfs over it
                side = top + ".side"
                shutil.rmtree(side, ignore_errors=True)
                sh("cp", "-a", os.path.join(top, "proj"), side)
                mount = os.path.join(top, "proj")
                sh("mount", "-t", "tmpfs", "-o", "size=512m", "tmpfs", mount)
                sh("cp", "-a", side + "/.", mount + "/")
                shutil.rmtree(side)
            sh("mount", "-o", f"remount,size={used(mount) + k}", mount)
            r = run(top, cmd)
            sh("mount", "-o", "remount,size=536870912", mount)
            now = snap(top)
            same = r.returncode == c.returncode and now == done
            notes = []
            if same:
                verdict = "= room"
            elif r.returncode == 0:
                verdict = "LIES"
                notes.append(f"exit 0, tree vs finished: {diff(done, now)}")
            elif now == before:
                verdict = "clean"
            else:
                verdict = "half"
                notes.append(f"vs start: {diff(before, now)}")
            unparse = [k2 for k2, v in now.items() if v.endswith(":UNPARSEABLE")]
            if unparse:
                notes.append(f"UNPARSEABLE {unparse}")
            again = ""
            if not same:
                r2 = run(top, cmd)
                now2 = snap(top)
                if r2.returncode != c.returncode or now2 != done:
                    verdict += "+STUCK"
                    notes.append(f"the rerun with room: exit {r2.returncode} {brief(r2)}; vs finished: {diff(done, now2)}")
                else:
                    again = "; rerun finishes"
            if os.environ.get("RAW"):
                print(f"---- raw stdout at {k} free\n{r.stdout}\n---- raw stderr\n{r.stderr}")
            key = f"{verdict}: exit {r.returncode} {brief(r)}"
            outcomes[key[:420]] += 1
            if VERBOSE or "LIES" in verdict or "STUCK" in verdict or unparse:
                findings += ("LIES" in verdict or "STUCK" in verdict or bool(unparse))
                print(f"  free {k:>7}: {verdict}: exit {r.returncode} {brief(r)}{again}")
                for nn in notes:
                    print(f"        !! {nn}")
                print(f"        stderr: {r.stderr.strip()[-400:]!r}")
            elif verdict == "half" and os.environ.get("HALF"):
                print(f"  free {k:>7}: half: exit {r.returncode} {brief(r)}{again}\n        {notes}")
            streak = streak + 1 if same else 0
        finally:
            subprocess.run(["umount", "-l", os.path.join(top, "proj")], capture_output=True) if DISK == "proj" else None
            subprocess.run(["umount", "-l", top], capture_output=True)
        k += STEP
    print(f"  {steps} sizes, {k - STEP} bytes free at the last; findings: {findings}")
    for o, cnt in sorted(outcomes.items()):
        print(f"    {cnt:>3} x {o}")
