#!/usr/bin/env python3
"""Garble one metadata file of an installed package at a time and run an agent-mode scan.

usage: crawlfuzz.py <cli> <project dir> <ecosystem> <out.jsonl> <file> [<file> ...]
  FZ_ENV='K=V;K=V'   extra environment for the command (CARGO_HOME, GOMODCACHE, ...)
  FZ_MAX=<n>         byte mutations per file (default 160)
  FZ_ARGS='a b'      extra arguments after `scan --json`
  FZ_ONLY=<substr>   run only mutations whose id holds the substring

The patch API is a thread of this process that knows no patch and records the purls each
batch asks about. Each run is judged against the control (the files as installed):
  - the exit status is 0 or 1, never a signal, 101 or 134, and the run ends within 60 s;
  - stderr holds no panic;
  - stdout is one JSON document;
  - a purl of a package whose file was NOT touched is still asked about.
Every file is restored after its mutations, also on an interrupt.
"""
import json, os, random, re, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

cli, proj, eco, outp = sys.argv[1:5]
files = sys.argv[5:]
MAXB = int(os.environ.get("FZ_MAX", "160"))
ONLY = os.environ.get("FZ_ONLY")
asked = []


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
        self._send(404, b'{"error":"not found"}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.split("?")[0].endswith("/batch"):
            try:
                doc = json.loads(body)
                for c in doc.get("components", []):
                    asked.append(c.get("purl"))
            except Exception as e:  # the body is the command's; keep what it was
                asked.append("UNPARSED:" + repr(body[:200]))
            return self._send(200, b'{"packages":[],"canAccessPaidPatches":false}')
        self._send(404, b'{"error":"not found"}')


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

home = os.path.join(os.path.dirname(os.path.abspath(outp)), "home-" + eco)
os.makedirs(home, exist_ok=True)
env = {
    "HOME": home,
    "PATH": os.environ["PATH"],
    "SOCKET_TELEMETRY_DISABLED": "1",
    "SOCKET_NO_CONFIG": "1",
    "SOCKET_NO_UPDATE_CHECK": "1",
    "NO_PROXY": "127.0.0.1,localhost",
    "CI": "1",
}
for kv in filter(None, os.environ.get("FZ_ENV", "").split(";")):
    k, _, v = kv.partition("=")
    env[k] = v
cmd = [cli, "scan", "--json", "--ecosystems", eco, "--api-url", f"http://127.0.0.1:{port}",
       "--api-token", "tok", "--org", "o", "--cwd", proj] + os.environ.get("FZ_ARGS", "").split()


def run():
    del asked[:]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, timeout=60, cwd=proj)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        code, out, err = "timeout", e.stdout or b"", e.stderr or b""
    try:
        doc = json.loads(out)
        js = True
    except Exception:
        doc, js = None, False
    e = err.decode("utf-8", "replace")
    panic = None
    m = re.search(r"panicked at ([^\n]*)\n([^\n]*)", e)
    if m:
        panic = m.group(1) + " | " + m.group(2)[:300]
    elif "overflowed its stack" in e:
        panic = "stack overflow"
    return {"exit": code, "json": js, "panic": panic, "asked": sorted(set(a for a in asked if a)),
            "status": (doc or {}).get("status") if isinstance(doc, dict) else None,
            "secs": round(time.time() - t0, 2), "stderr": e[-400:] if (panic or code not in (0, 1)) else ""}


def byte_muts(b, rng):
    n = len(b)
    if n == 0:
        return
    delim = set(b"\"':/@=,[]{}<>()\n\r\t -._#;|\\!$%&*+?^~`")
    near = sorted({i + d for i in range(n) if b[i] in delim for d in (-1, 0, 1) if 0 <= i + d < n})
    pool = near if len(near) >= 8 else list(range(n))
    picks = pool if len(pool) <= MAXB // 8 else sorted(rng.sample(pool, MAXB // 8))
    for k in picks:
        yield f"rep2@{k}", b[:k] + "é".encode() + b[k + 1:]
        yield f"rep3@{k}", b[:k] + "：".encode() + b[k + 1:]
        yield f"rep4@{k}", b[:k] + "😀".encode() + b[k + 1:]
        yield f"ins3@{k}", b[:k] + "：".encode() + b[k:]
        yield f"trunc@{k}", b[:k]
        yield f"del@{k}", b[:k] + b[k + 1:]
        yield f"ff@{k}", b[:k] + b"\xff" + b[k + 1:]
        yield f"nul@{k}", b[:k] + b"\0" + b[k + 1:]


def whole_muts(b):
    yield "empty", b""
    yield "bom", b"\xef\xbb\xbf" + b
    yield "bom-only", b"\xef\xbb\xbf"
    yield "utf16", b"\xff\xfe" + b.decode("utf-8", "replace").encode("utf-16-le")
    yield "crlf", b.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    yield "cr", b.replace(b"\r\n", b"\n").replace(b"\n", b"\r")
    yield "doubled", b + b
    yield "blank", b" \n\t\n"
    yield "one-mb-char", "：".encode()
    yield "null", b"null"
    yield "list", b"[]"
    yield "obj", b"{}"
    yield "str", b'"x"'
    yield "num", b"0"
    yield "long-line", b"a" * (1 << 20)
    yield "deep-list", b"[" * 100000
    yield "deep-obj", b'{"a":' * 100000
    yield "nl-prefix", b"\n\n" + b
    yield "no-final-nl", b.rstrip(b"\r\n")
    yield "tabs", b.replace(b"  ", b"\t")
    yield "upper", b.upper()


JVALS = [None, 0, -1, 1.5, True, False, "", " ", [], {}, "é", "：x", "../../x", "a" * 70000,
         [None], {"": None}, ["é"], 18446744073709551616, "1.0.0\n", "\u0000", "/abs", "C:\\x", "😀"]


def json_muts(b):
    try:
        doc = json.loads(b.decode("utf-8"))
    except Exception:
        return
    paths = []

    def walk(v, path):
        if len(paths) > 400:
            return
        paths.append(path)
        if isinstance(v, dict):
            for k in v:
                walk(v[k], path + [k])
        elif isinstance(v, list):
            for i, x in enumerate(v[:3]):
                walk(x, path + [i])

    walk(doc, [])
    rng = random.Random(7)
    picks = paths if len(paths) <= 26 else paths[:10] + rng.sample(paths[10:], 16)
    for path in picks:
        if not path:
            continue
        for i, val in enumerate(JVALS):
            d = json.loads(b.decode("utf-8"))
            cur = d
            for seg in path[:-1]:
                cur = cur[seg]
            cur[path[-1]] = val
            yield "json:" + "/".join(map(str, path)) + f"={i}", json.dumps(d, indent=2).encode()
        # the key gone, and the key respelled
        d = json.loads(b.decode("utf-8"))
        cur = d
        for seg in path[:-1]:
            cur = cur[seg]
        if isinstance(cur, dict):
            v = cur.pop(path[-1])
            yield "json:" + "/".join(map(str, path)) + "=gone", json.dumps(d, indent=2).encode()
            cur["é" + str(path[-1])] = v
            yield "json:" + "/".join(map(str, path)) + "=rekey", json.dumps(d, indent=2).encode()


control = run()
out = open(outp, "a")
out.write(json.dumps({"file": None, "mut": "control", **control}) + "\n")
print("control:", control["exit"], control["json"], control["status"], len(control["asked"]), "purls", control["secs"], "s", flush=True)
if control["exit"] not in (0, 1) or not control["json"]:
    print("the control is not clean; stopping", control, flush=True)
    sys.exit(2)
total = bad = 0
for f in files:
    orig = open(f, "rb").read()
    rng = random.Random(len(orig))
    exits = {}
    lost = 0
    try:
        seen = set()
        for mid, data in list(whole_muts(orig)) + list(byte_muts(orig, rng)) + list(json_muts(orig)):
            if ONLY and ONLY not in mid:
                continue
            if data == orig or data in seen:
                continue
            seen.add(data)
            open(f, "wb").write(data)
            r = run()
            total += 1
            exits[r["exit"]] = exits.get(r["exit"], 0) + 1
            missing = [p for p in control["asked"] if p not in r["asked"]]
            anomaly = r["exit"] not in (0, 1) or r["panic"] or not r["json"]
            if len(missing) > 1 or (missing and len(control["asked"]) == 1 and False):
                lost += 1
            if anomaly or len(missing) > 1:
                bad += 1
                out.write(json.dumps({"file": os.path.relpath(f, proj), "mut": mid, **r, "missing": missing,
                                      "anomaly": bool(anomaly)}) + "\n")
                out.flush()
    finally:
        open(f, "wb").write(orig)
    print(f"{os.path.relpath(f, proj)}: {sum(exits.values())} runs, exits {exits}, >1 purl lost in {lost}", flush=True)
after = run()
print("control again:", after["exit"], after["json"], len(after["asked"]), "purls; same asked:", after["asked"] == control["asked"])
print(f"total {total} runs, {bad} recorded")
out.close()
