#!/usr/bin/env python3
"""A hosted patch server for real npm packages, on one loopback origin:
the Socket API (batch, by-package, package, view), each patched tarball at
its granted URL and the patch's own registry document beside it. Enough for
`scan --mode hosted` (trustLockfile and the registry route), `scan --mode
vendored`, `vex`, `rollback` and `vendor --revert` on a project locked by
a real npm-family tool.
usage: hapi.py <port> <log> <name>@<version>[=<file-in-package>[+<file>...]] ...
  socket-patch <command> --api-url http://127.0.0.1:<port> --api-token tok
      --org o --patch-server-url http://127.0.0.1:<port>
The patched tarball is the registry's (`npm pack`) with a marker line
prepended to the named file (default index.js); `=a+b` names more than one,
each a patched file of the record. HAPI_SEED=<n> serves another
patch (uuid, bytes, a later publishedAt) for the same releases: restart with
it for a newer patch. A fresh checkout of a project is its files without
node_modules and .git. HAPI_BERRY=<path to yarn.js> adds the Yarn Berry
cache checksum of each patched tarball (asked of that yarn), which vendored
and hosted mode need on a berry lock, and the upstream record
(`/upstream/npm/<uuid>.json`) a hosted berry undo asks for. Berry refuses
plain http: give the project `unsafeHttpWhitelist: ["127.0.0.1"]`.
HAPI_DEPS=<json object> is merged into the dependencies of the patched
package.json (null drops one), which then is a patched file of the record;
HAPI_MARKER=<line> is the line prepended to the named file.
HAPI_WITHDRAWN=<uuid>[,<uuid>] answers "withdrawn" for those patches and
offers none for their packages: restart with it over a project that pins
them, and a hosted scan restores the pins. HAPI_REF=1 states each served
tarball's own package.json text (`npmPackageJson`) and its sha1 in the
grant, so a Yarn pin needs no download (#2627); HAPI_REF=nosha1 states the
text alone (a classic pin then downloads). HAPI_REF_FILE=<path> reads that
switch from a file on every request, so one running server answers both
ways for the same tarballs. Other values state something else in place of
the text, each with no sha1: `text:<any text>`, `bom` (the text behind a
byte order mark), `big` (the text and 4 MiB of blanks), `number` (7).
HAPI_VULNS=<json object> is the record's `vulnerabilities` map (default: one
made-up advisory), for rows that need the patch to claim a real one."""
import base64, gzip, hashlib, io, json, subprocess, sys, tarfile, tempfile, os, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile = int(sys.argv[1]), sys.argv[2]
ORIGIN = f"http://127.0.0.1:{port}"
TOKEN = "22222222-2222-4222-8222-222222222222"
SEED = int(os.environ.get("HAPI_SEED", "0"))
MARKER = os.environ["HAPI_MARKER"].encode() + b"\n" if os.environ.get("HAPI_MARKER") else (b"/* socket-patched */\n" if not SEED else b"/* socket-patched %d */\n" % SEED)
DEPS = json.loads(os.environ.get("HAPI_DEPS", "{}"))
WITHDRAWN = set(filter(None, os.environ.get("HAPI_WITHDRAWN", "").split(",")))
VULNS = json.loads(os.environ.get("HAPI_VULNS") or '{"GHSA-xxxx-yyyy-zzzz": {"cves": [], "summary": "s", "severity": "high", "description": "d"}}')
REF_FILE = os.environ.get("HAPI_REF_FILE")
def ref(): return open(REF_FILE).read().strip() if REF_FILE and os.path.exists(REF_FILE) else os.environ.get("HAPI_REF", "")
def stated(p):
    r = ref()
    if r.startswith("text:"): return r[5:]
    if r == "bom": return "\ufeff" + p["pj_text"]
    if r == "big": return p["pj_text"] + " " * (4 * 1024 * 1024 + 1)
    if r == "number": return 7
    return p["pj_text"]
def git_sha256(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
P = {}; UP = {}
for i, arg in enumerate(sys.argv[3:]):
    spec, _, member = arg.partition("=")
    member = member or "index.js"
    members = member.split("+"); member = members[0]; more = {}
    name, _, version = spec.rpartition("@")
    uuid = "%08x-1111-4111-8111-%012x" % (0xa0000000 + i + 0x100000 * SEED, i)
    d = tempfile.mkdtemp()
    out = subprocess.run(["npm", "pack", spec, "--silent", "--pack-destination", d], capture_output=True, text=True)
    tgz = os.path.join(d, os.listdir(d)[0])
    src = tarfile.open(tgz, "r:gz")
    buf = io.BytesIO(); manifest = None; before = after = None; pj_before = pj_after = None; pj_text = None
    with tarfile.open(fileobj=buf, mode="w:gz") as dst:
        for m in src.getmembers():
            data = src.extractfile(m).read() if m.isfile() else None
            if m.name == "package/package.json":
                manifest = json.loads(data)
                if DEPS:
                    deps = dict(manifest.get("dependencies") or {})
                    for k, v in DEPS.items():
                        if v is None: deps.pop(k, None)
                        else: deps[k] = v
                    if deps: manifest["dependencies"] = deps
                    else: manifest.pop("dependencies", None)
                    pj_before = git_sha256(data); data = (json.dumps(manifest, indent=2) + "\n").encode(); pj_after = git_sha256(data); m.size = len(data)
                pj_text = data
            if m.name == "package/" + member:
                before = git_sha256(data); data = MARKER + data; after = git_sha256(data); m.size = len(data)
            elif m.name[len("package/"):] in members[1:]:
                b = git_sha256(data); data = MARKER + data; more[m.name] = {"beforeHash": b, "afterHash": git_sha256(data)}; m.size = len(data)
            dst.addfile(m, io.BytesIO(data) if data is not None else None)
    assert before, f"{member} not in {spec}"
    patched = buf.getvalue()
    sri = "sha512-" + base64.b64encode(hashlib.sha512(patched).digest()).decode()
    reg = f"/patch/npm/{name}/{version}/{TOKEN}/{uuid}/"
    base = name.rsplit("/", 1)[-1]
    berry = None
    if os.environ.get("HAPI_BERRY"):
        b = tempfile.mkdtemp(); open(os.path.join(b, "patched.tgz"), "wb").write(patched)
        json.dump({"name": "boot", "version": "0.0.0", "private": True, "dependencies": {name: version},
                   "resolutions": {name: "file:./patched.tgz"}}, open(os.path.join(b, "package.json"), "w"))
        open(os.path.join(b, ".yarnrc.yml"), "w").write("nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\n")
        open(os.path.join(b, "yarn.lock"), "w").close()
        env = dict(os.environ); env.pop("CI", None); env["YARN_GLOBAL_FOLDER"] = os.path.join(b, "global")
        r = subprocess.run(["node", os.environ["HAPI_BERRY"], "install", "--mode=skip-build"], cwd=b, env=env, capture_output=True, text=True)
        lock = open(os.path.join(b, "yarn.lock")).read()
        block = lock.split('"%s@file:./patched.tgz' % name, 1)[1].split("\n\n", 1)[0] if "@file:./patched.tgz" in lock else ""
        for line in block.splitlines():
            if line.strip().startswith("checksum:"): berry = line.split(":", 1)[1].strip()
        assert berry, f"no berry checksum for {spec}: {r.stdout[-600:]}"
        b = tempfile.mkdtemp()
        json.dump({"name": "boot", "version": "0.0.0", "private": True, "dependencies": {name: version}}, open(os.path.join(b, "package.json"), "w"))
        open(os.path.join(b, ".yarnrc.yml"), "w").write("nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\n")
        open(os.path.join(b, "yarn.lock"), "w").close()
        env["YARN_GLOBAL_FOLDER"] = os.path.join(b, "global")
        r = subprocess.run(["node", os.environ["HAPI_BERRY"], "install", "--mode=skip-build"], cwd=b, env=env, capture_output=True, text=True)
        lock = open(os.path.join(b, "yarn.lock")).read()
        block = lock.split('"%s@npm:%s":' % (name, version), 1)[1].split("\n\n", 1)[0]
        up_berry = [l.split(":", 1)[1].strip() for l in block.splitlines() if l.strip().startswith("checksum:")][0]
        up_sri = "sha512-" + base64.b64encode(hashlib.sha512(open(tgz, "rb").read()).digest()).decode()
        UP[uuid] = {"name": name, "version": version, "integrity": up_sri, "yarnBerry10c0": up_berry}
    P[uuid] = dict(name=name, version=version, purl=f"pkg:npm/{name}@{version}", uuid=uuid, tgz=patched, sri=sri, berry=berry,
                   reg=reg, tarball=f"{reg}{base}-{version}.tgz", manifest=manifest, member=member, more=more, before=before, after=after, pj=(pj_before, pj_after),
                   pj_text=pj_text.decode("utf-8", "surrogateescape").encode("utf-8", "replace").decode() if pj_text is not None else None, sha1=hashlib.sha1(patched).hexdigest())
    print(uuid, spec, sri[:24], flush=True)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _log(self, s): open(logfile, "a").write(s + "\n")
    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?")[0])
        self._log(f"GET {path}")
        for u, doc in UP.items():
            if path == f"/upstream/npm/{u}.json": return self._send(200, json.dumps(doc).encode())
        for p in P.values():
            if path == p["tarball"]: return self._send(200, p["tgz"], "application/octet-stream")
            if path == p["reg"] + p["name"]:
                doc = dict(p["manifest"]); doc["dist"] = {"tarball": ORIGIN + p["tarball"], "integrity": p["sri"]}
                return self._send(200, json.dumps({"name": p["name"], "dist-tags": {"latest": p["version"]},
                                                   "versions": {p["version"]: doc}}).encode())
            if path.endswith("/patches/view/" + p["uuid"]):
                return self._send(200, json.dumps({"uuid": p["uuid"], "purl": p["purl"], "publishedAt": "2026-0%d-01T00:00:00Z" % (1 + SEED),
                    "files": dict([("package/" + p["member"], {"beforeHash": p["before"], "afterHash": p["after"]})] + list(p["more"].items()) + ([("package/package.json", {"beforeHash": p["pj"][0], "afterHash": p["pj"][1]})] if p["pj"][0] else [])),
                    "vulnerabilities": VULNS,
                    "description": "x", "license": "MIT", "tier": "free"}).encode())
        if "/patches/by-package/" in path:
            tail = path.split("/patches/by-package/", 1)[1]
            hits = [p for p in P.values() if (p["purl"] == tail or p["purl"] in tail) and p["uuid"] not in WITHDRAWN]
            return self._send(200, json.dumps({"patches": [{"uuid": p["uuid"], "purl": p["purl"], "publishedAt": "2026-0%d-01T00:00:00Z" % (1 + SEED),
                "description": "x", "license": "MIT", "tier": "free", "vulnerabilities": {}} for p in hits],
                "canAccessPaidPatches": False}).encode())
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        self._log(f"POST {path} {body[:300].decode(errors='replace')}")
        if path.endswith("/patches/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            pk = [{"purl": p["purl"], "patches": [{"uuid": p["uuid"], "purl": p["purl"], "tier": "free", "cveIds": [], "ghsaIds": [],
                   "severity": "high", "title": "fixture"}]} for p in P.values() if p["purl"] in asked and p["uuid"] not in WITHDRAWN]
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        if path.endswith("/patches/package"):
            res = {p["uuid"]: {"status": "withdrawn"} if p["uuid"] in WITHDRAWN else {"status": "granted", "url": ORIGIN + p["tarball"], "purl": p["purl"],
                   "artifacts": [{"kind": "tarball", "url": ORIGIN + p["tarball"], "integrity": dict({"sha512": p["sri"]}, **({"sha1": p["sha1"]} if ref() == "1" else {}))}]
                       + ([{"kind": "yarn-berry-zip", "integrity": {"yarnBerry10c0": p["berry"]}}] if p["berry"] else []),
                   "registryOverride": None, "npmRegistryUrl": ORIGIN + p["reg"], **({"npmPackageJson": stated(p)} if ref() else {})} for p in P.values()}
            return self._send(200, json.dumps({"results": res}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
