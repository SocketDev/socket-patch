#!/usr/bin/env python3
"""A stand-in patch service for any npm package, for the parity rows.
`../hapi.py` is the one to use for rows that install with a real tool; this
one adds what a comparison of the two hosted engines needs.

usage: wapi.py <port> <workdir> <name@version> [...]

Env: HAPI_SEED (another value gives another patch of the same release),
HAPI_NOROUTE=1 (no npmRegistryUrl: the trustLockfile path),
HAPI_NOPKGJSON=1 (no npmPackageJson: the scan downloads the tarball),
HAPI_WITHDRAWN="name@version ..." (those patches leave the search results
and their uuids answer `withdrawn`).
Serves the org API (/v0/orgs/<org>/patches/...), the proxy (/patch/...),
the patched tarball and the patch's registry document. Every request is
appended to <workdir>/requests.log.
"""
import base64, gzip, hashlib, io, json, os, subprocess, sys, tarfile, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, work = int(sys.argv[1]), os.path.abspath(sys.argv[2])
specs = sys.argv[3:]
seed = os.environ.get("HAPI_SEED", "0")
origin = f"http://127.0.0.1:{port}"
os.makedirs(work + "/packs", exist_ok=True)
P, FILES, DOCS = {}, {}, {}


def uid(text):
    h = hashlib.sha256(text.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"


def gitsha(data):
    return hashlib.sha256(b"blob %d\0" % len(data) + data).hexdigest()


for spec in specs:
    name, version = spec.rsplit("@", 1)
    base = name.split("/")[-1]
    tgz = f"{work}/packs/{name.replace('/', '-').lstrip('@')}-{version}.tgz"
    if not os.path.exists(tgz):
        subprocess.run(["npm", "pack", spec, "--silent"], cwd=work + "/packs", check=True,
                       stdout=subprocess.DEVNULL)
    src = tarfile.open(tgz)
    out, patched, before, after, pkgjson = io.BytesIO(), None, None, None, None
    dst = tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT)
    members = [m for m in src.getmembers() if m.isfile()]
    target = next((m.name for m in members if m.name.endswith(".js")), members[0].name)
    for m in members:
        data = src.extractfile(m).read()
        if m.name == "package/package.json":
            pkgjson = data.decode()
        if m.name == target:
            before = data
            data = data + f"\n// socket-patch stand-in {seed}\n".encode()
            after, patched = data, m.name
        info = tarfile.TarInfo(m.name)
        info.size, info.mode, info.mtime = len(data), m.mode, 0
        dst.addfile(info, io.BytesIO(data))
    dst.close()
    raw = gzip.compress(out.getvalue(), mtime=0)
    uuid = uid(f"patch:{spec}:{seed}")
    token = uid(f"grant:{uuid}")
    directory = f"/patch/npm/{name}/{version}/{token}/{uuid}/"
    path = f"{directory}{base}-{version}.tgz"
    purl = f"pkg:npm/{name}@{version}"
    sha512 = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    sha1 = hashlib.sha1(raw).hexdigest()
    ref = {"status": "granted", "url": origin + path, "purl": purl, "registryOverride": None,
           "artifacts": [{"kind": "tarball", "url": origin + path, "integrity": {
               "sha512": sha512, "sha1": sha1, "sha256": hashlib.sha256(raw).hexdigest()}}]}
    if not os.environ.get("HAPI_NOROUTE"):
        ref["npmRegistryUrl"] = origin + directory
    if not os.environ.get("HAPI_NOPKGJSON"):
        ref["npmPackageJson"] = pkgjson
    published = "2025-06-01T00:00:00Z" if seed == "0" else "2026-06-01T00:00:00Z"
    ghsa = "GHSA-" + "-".join([hashlib.sha1(purl.encode()).hexdigest()[i:i + 4] for i in (0, 4, 8)])
    vuln = {ghsa: {"cves": ["CVE-2024-0001"], "summary": "stand-in", "severity": "high",
                   "description": "stand-in"}}
    P[purl] = {
        "uuid": uuid, "ref": ref,
        "batch": {"uuid": uuid, "purl": purl, "tier": "free", "cveIds": ["CVE-2024-0001"],
                  "ghsaIds": [ghsa], "severity": "high", "title": f"Stand-in patch for {purl}",
                  "publishedAt": published},
        "search": {"uuid": uuid, "purl": purl, "publishedAt": published, "description": "stand-in",
                   "license": "MIT", "tier": "free", "vulnerabilities": vuln},
        "view": {"uuid": uuid, "purl": purl, "publishedAt": published, "description": "stand-in",
                 "license": "MIT", "tier": "free", "vulnerabilities": vuln,
                 "files": {patched: {"beforeHash": gitsha(before), "afterHash": gitsha(after),
                                     "blobContent": base64.b64encode(after).decode(),
                                     "beforeBlobContent": base64.b64encode(before).decode()}}},
    }
    FILES[path] = raw
    manifest = json.loads(pkgjson)
    manifest["dist"] = {"tarball": origin + path, "integrity": sha512, "shasum": sha1}
    DOCS[directory + urllib.parse.quote(name, safe="@")] = DOCS[directory + name] = \
        DOCS[directory + name.replace("/", "%2f")] = DOCS[directory + name.replace("/", "%2F")] = {
        "name": name, "dist-tags": {"latest": version}, "versions": {version: manifest}}
    print(f"{purl} {uuid} {origin}{path}", flush=True)

BY_UUID = {p["uuid"]: p for p in P.values()}
for spec in os.environ.get("HAPI_WITHDRAWN", "").split():
    name, version = spec.rsplit("@", 1)
    gone = P.pop(f"pkg:npm/{name}@{version}")
    gone["ref"] = {"status": "withdrawn"}
    print(f"withdrawn {name}@{version} {gone['uuid']}", flush=True)


def norm(purl):
    return urllib.parse.unquote(purl).split("?")[0]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, status, body, ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?")[0]
        with open(work + "/requests.log", "a") as log:
            log.write(f"{method} {self.path} {body[:400].decode(errors='replace')}\n")
        rest = None
        if path.startswith("/v0/orgs/") and "/patches/" in path:
            rest = path.split("/patches/", 1)[1]
        elif path.startswith("/patch/"):
            rest = path[len("/patch/"):]
        if method == "GET" and path in FILES:
            return self.send(200, FILES[path], "application/octet-stream")
        if method == "GET" and path in DOCS:
            return self.send(200, DOCS[path])
        if method == "GET" and path == "/v0/organizations":
            return self.send(200, {"organizations": {"o": {"id": "o", "name": None, "image": None,
                                                           "plan": "enterprise", "slug": "acme"}}})
        if method == "POST" and rest == "batch":
            packages = []
            for comp in json.loads(body)["components"]:
                p = P.get(norm(comp["purl"]))
                if p:
                    packages.append({"purl": comp["purl"], "patches": [p["batch"]]})
            return self.send(200, {"packages": packages, "canAccessPaidPatches": True})
        if method == "POST" and rest == "package":
            results = {}
            for u in json.loads(body)["uuids"]:
                results[u] = BY_UUID[u]["ref"] if u in BY_UUID else {"status": "not_found"}
            return self.send(200, {"results": results})
        if method == "GET" and rest and rest.startswith("view/"):
            p = BY_UUID.get(rest[5:])
            return self.send(200, p["view"]) if p else self.send(404, {"error": "not found"})
        if method == "GET" and rest and rest.startswith("by-package/"):
            p = P.get(norm(rest[11:]))
            return self.send(200, {"patches": [p["search"]] if p else [],
                                   "canAccessPaidPatches": True})
        with open(work + "/requests.log", "a") as log:
            log.write(f"  UNSERVED {method} {self.path}\n")
        self.send(404, {"error": "not served"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
