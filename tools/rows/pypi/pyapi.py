#!/usr/bin/env python3
"""A hosted patch server for one real PyPI wheel, on one loopback origin:
the Socket API (batch, by-package, package, view, organizations) and the
patched wheel at its granted URL. Enough for `scan --mode hosted`,
`scan --mode vendored`, `vex`, `rollback` and `remove` on a project locked
by a real Python tool.
usage: pyapi.py <port> <log> <wheel-file> <name> <record-version> <member>
  socket-patch <command> --api-url http://127.0.0.1:<port> --api-token tok
      --org o --patch-server-url http://127.0.0.1:<port>
<record-version> is the spelling the patch record carries (the registry's).
The batch endpoint answers that spelling only, unless PYAPI_ANY=1: then it
answers any PEP 440 spelling of the release with the record's purl.
The patched wheel is the registry's with a marker line appended to
<member> and its RECORD line rewritten. PYAPI_REQUIRES=<requirement> adds a
Requires-Dist header to the wheel's METADATA (a second patched file of the
record); PYAPI_MARKER=<text> is the text appended to <member>;
PYAPI_UUID=<uuid> is the patch's uuid (another one: a newer patch);
PYAPI_NOSHA=1 grants the artifact with no sha256 (a hosted scan then warns
`<name> has no sha256 integrity` and pins nothing). PYAPI_REF=1 states the
header block of the served wheel's METADATA in the grant
(`pypiWheelMetadata`), so a uv pin needs no download (#2627);
PYAPI_REF_FILE=<path> reads that switch from a file on every request.
PYAPI_VULNS=<json object> is the record's `vulnerabilities` map (default:
one made-up advisory)."""
import base64, hashlib, io, json, os, sys, urllib.parse, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, logfile, wheel, name, version, member = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
ORIGIN = f"http://127.0.0.1:{port}"
TOKEN = "22222222-2222-4222-8222-222222222222"
UUID = os.environ.get("PYAPI_UUID") or "a0000000-1111-4111-8111-000000000000"
MARKER = os.environ["PYAPI_MARKER"].encode() if os.environ.get("PYAPI_MARKER") else b"\n# socket-patched\n"
REQUIRES = os.environ.get("PYAPI_REQUIRES")
ANY = os.environ.get("PYAPI_ANY") == "1"
def git_sha256(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
def b64(b): return base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()
src = zipfile.ZipFile(wheel)
buf = io.BytesIO(); before = after = None; meta_name = meta_before = meta_after = meta_new = None; served_meta = b""
new = None
# Two passes: a wheel may list RECORD before the patched member.
entries = [(info, src.read(info.filename)) for info in src.infolist()]
for i, (info, data) in enumerate(entries):
    if info.filename == member:
        before = git_sha256(data); data = data + MARKER; after = git_sha256(data); new = data
    if REQUIRES and info.filename.endswith(".dist-info/METADATA"):
        meta_name = info.filename; meta_before = git_sha256(data)
        head, sep, body = data.decode().partition("\n\n")
        data = (head + "\nRequires-Dist: " + REQUIRES + sep + body).encode(); meta_after = git_sha256(data); meta_new = data
    if info.filename.endswith(".dist-info/METADATA") and info.filename.count("/") == 1:
        served_meta = data
    entries[i] = (info, data)
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
    for info, data in entries:
        if info.filename.endswith(".dist-info/RECORD") and new is not None:
            lines = []
            for line in data.decode().splitlines():
                if line.startswith(member + ","):
                    line = f"{member},sha256={b64(new)},{len(new)}"
                if meta_name and line.startswith(meta_name + ","):
                    line = f"{meta_name},sha256={b64(meta_new)},{len(meta_new)}"
                lines.append(line)
            data = ("\n".join(lines) + "\n").encode()
        dst.writestr(info, data)
assert before, f"{member} not in {wheel}"
patched = buf.getvalue()
leaf = os.path.basename(wheel)
PURL = f"pkg:pypi/{name}@{version}"
PATH = f"/patch/pypi/{name}/{version}/{TOKEN}/{UUID}/{leaf}"
SHA256 = hashlib.sha256(patched).hexdigest()
SRI = "sha512-" + base64.b64encode(hashlib.sha512(patched).digest()).decode()
print(UUID, PURL, SHA256, flush=True)
REF_FILE = os.environ.get("PYAPI_REF_FILE")
def ref(): return open(REF_FILE).read().strip() if REF_FILE and os.path.exists(REF_FILE) else os.environ.get("PYAPI_REF", "")
# The header block of the served wheel's METADATA: every line before the first empty one.
_lines = served_meta.decode("utf-8", "replace").splitlines(keepends=True)
HEADERS = "".join(_lines[:next((i for i, l in enumerate(_lines) if l.strip("\r\n") == ""), len(_lines))])
def norm(v):
    try:
        from packaging.version import Version
        return str(Version(v))
    except Exception:
        return v
def asked_matches(purl):
    base = purl.split("?")[0]
    if base == PURL: return True
    if not ANY or not base.startswith(f"pkg:pypi/{name}@"): return False
    return norm(base.rsplit("@", 1)[1]) == norm(version)
VIEW = {"uuid": UUID, "purl": PURL, "publishedAt": "2026-01-01T00:00:00Z",
        "files": dict([(member, {"beforeHash": before, "afterHash": after})] + ([(meta_name, {"beforeHash": meta_before, "afterHash": meta_after})] if meta_name else [])),
        "vulnerabilities": json.loads(os.environ.get("PYAPI_VULNS") or '{"GHSA-xxxx-yyyy-zzzz": {"cves": ["CVE-2024-10000"], "summary": "s", "severity": "high", "description": "d"}}'),
        "description": "x", "license": "MIT", "tier": "free"}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def _log(self, s): open(logfile, "a").write(s + "\n")
    def do_HEAD(self):
        self._log(f"HEAD {self.path}"); self._send(404, b"")
    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?")[0])
        self._log(f"GET {path}")
        if path == PATH: return self._send(200, patched, "application/octet-stream")
        if path.endswith("/view/" + UUID): return self._send(200, json.dumps(VIEW).encode())
        if "/by-package/" in path:
            tail = path.split("/by-package/", 1)[1]
            hits = [dict(uuid=UUID, purl=PURL, publishedAt="2026-01-01T00:00:00Z", description="x", license="MIT", tier="free",
                         vulnerabilities=VIEW["vulnerabilities"])] if asked_matches(tail) else []
            return self._send(200, json.dumps({"patches": hits, "canAccessPaidPatches": False}).encode())
        if path == "/v0/organizations":
            return self._send(200, json.dumps({"organizations": {"o": {"id": "o", "name": None, "image": None, "plan": "enterprise", "slug": "o"}}}).encode())
        self._send(404, b'{"error":"not found"}')
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        self._log(f"POST {path} {body[:400].decode(errors='replace')}")
        if path.endswith("/batch"):
            asked = [c.get("purl") for c in json.loads(body).get("components", [])]
            hit = any(asked_matches(a) for a in asked if a)
            pk = [{"purl": PURL, "patches": [{"uuid": UUID, "purl": PURL, "tier": "free", "cveIds": ["CVE-2024-10000"], "ghsaIds": ["GHSA-xxxx-yyyy-zzzz"],
                   "severity": "high", "title": "fixture", "publishedAt": "2026-01-01T00:00:00Z"}]}] if hit else []
            return self._send(200, json.dumps({"packages": pk, "canAccessPaidPatches": False}).encode())
        if path.endswith("/package"):
            url = ORIGIN + PATH
            res = {UUID: {"status": "granted", "url": url, "purl": PURL,
                          "artifacts": [{"kind": "tarball", "url": url, "integrity": ({"sha512": SRI} if os.environ.get("PYAPI_NOSHA") else {"sha256": SHA256, "sha512": SRI})}],
                          "registryOverride": None}}
            if ref(): res[UUID]["pypiWheelMetadata"] = HEADERS
            return self._send(200, json.dumps({"results": res}).encode())
        self._send(404, b'{"error":"not found"}')
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
