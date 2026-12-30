#!/usr/bin/env python3
"""Garble one project file of a bench fixture at a time; run a hosted scan, vex and rollback.

usage: hostfuzz.py <fx dir> <pm> <out.jsonl> [<file relative to the project> ...]
  <fx dir>/<pm>.serve.log is the output of
      socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <fx dir>/<pm>
  which must still be running (it is the patch API). With no file named: every regular file
  of the project's top two levels outside the installed trees.
  FZ_MAX=<n> byte mutations per file (default 120); FZ_ONLY=<substr>; FZ_CMDS=scan,vex,rollback
  FZ_BASE=pinned: the base is the project after one wet hosted scan, and with no file named
  the files are the ones that scan wrote. FZ_KINDS=trunc: only cuts, at every change of
  character class (at most FZ_MAX per file). FZ_BIN=<cli> runs another binary.

Per mutation the project is copied afresh from the fixture's pristine copy, the file is
garbled, and the commands run in order on that copy. A row is recorded when a command ends
on a signal or with a status other than 0, 1 or 2, prints a panic, runs past 120 s, or (scan
and rollback, which run with --json) prints something that is not one JSON document.
"""
import json, os, random, re, shutil, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

fx, pm, outp = sys.argv[1:4]
files = sys.argv[4:]
MAXB = int(os.environ.get("FZ_MAX", "120"))
ONLY = os.environ.get("FZ_ONLY")
CMDS = os.environ.get("FZ_CMDS", "scan,vex,rollback").split(",")
line = open(os.path.join(fx, pm + ".serve.log")).read().strip().splitlines()[-1]
toks = line.split(" ")
assert toks[0] == "env" and toks[1] == "-i", line[:80]
env = {}
i = 2
while "=" in toks[i] and not toks[i].startswith("/"):
    k, _, v = toks[i].partition("=")
    env[k] = v
    i += 1
cli = os.environ.get("FZ_BIN", toks[i])
base = os.path.join(fx, pm, pm + "-hosted")
pristine, work = os.path.join(base, "pristine", "project"), os.path.join(base, "work", "project")
SKIP = {"node_modules", ".venv", "vendor", ".git", "target"}
CHANGED_ONLY = os.environ.get("FZ_BASE") == "pinned" and not files
if not files:
    for root, dirs, fs in os.walk(pristine):
        rel = os.path.relpath(root, pristine)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        dirs[:] = [d for d in dirs if d not in SKIP and depth < 1]
        for f in fs:
            files.append(os.path.normpath(os.path.join(rel, f)))
    files.sort()


def reset():
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(pristine, work, symlinks=True)


def run(args, want_json):
    t0 = time.time()
    try:
        p = subprocess.run([cli] + args + ["--cwd", work], env=env, capture_output=True, timeout=120, cwd=work)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        code, out, err = "timeout", e.stdout or b"", e.stderr or b""
    js = True
    status = None
    codes = []
    if want_json:
        try:
            doc = json.loads(out)
            status = doc.get("status")
            codes = sorted({w.get("code") for w in doc.get("warnings", []) if isinstance(w, dict)} |
                           {e.get("errorCode") for e in doc.get("events", []) if isinstance(e, dict) and e.get("errorCode")})
        except Exception:
            js = False
    e = err.decode("utf-8", "replace")
    panic = None
    m = re.search(r"panicked at ([^\n]*)\n([^\n]*)", e)
    if m:
        panic = m.group(1) + " | " + m.group(2)[:400]
    elif "overflowed its stack" in e:
        panic = "stack overflow"
    bad = code not in (0, 1, 2) or panic or not js
    return {"exit": code, "json": js, "panic": panic, "status": status, "codes": codes[:6],
            "secs": round(time.time() - t0, 2), "stderr": e[-500:] if bad else "", "bad": bool(bad)}


ARGS = {"scan": (["scan", "--json"], True), "vex": (["vex", "--product", "pkg:generic/bench@1"], False),
        "rollback": (["rollback", "--yes", "--json"], True), "dry": (["scan", "--json", "--dry-run"], True),
        "vendored": (["scan", "--json", "--mode", "vendored", "--yes"], True), "list": (["list", "--json"], True),
        "check": (["apply", "--check", "--json"], True), "repair": (["repair", "--json"], True)}


def cycle():
    res = {}
    for c in CMDS:
        a, wj = ARGS[c]
        res[c] = run(a, wj)
    return res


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
    yield "mb-comment-hash", "# のパッチ：\n".encode() + b
    yield "mb-comment-slash", "// のパッチ：\n".encode() + b
    yield "mb-tail", b + "\n# “é”：😀\n".encode()
    yield "conflict", b"<<<<<<< HEAD\n" + b[: len(b) // 2] + b"\n=======\n" + b[len(b) // 2:] + b"\n>>>>>>> other\n"
    # every non-blank line's first ASCII letter after a quote or '=' replaced by a multibyte one
    yield "mb-after-quote", re.sub(rb'(["\'=/@:])([A-Za-z0-9])', lambda m: m.group(1) + "é".encode(), b)
    yield "mb-before-quote", re.sub(rb'([A-Za-z0-9])(["\'=/@:])', lambda m: "：".encode() + m.group(2), b)
    yield "mb-urls", re.sub(rb'(https?://)', lambda m: "：".encode() + m.group(1), b)
    yield "mb-urls-after", re.sub(rb'(https?://[^\s"\'<>]*)', lambda m: m.group(1) + "：".encode(), b)
    yield "mb-versions", re.sub(rb'(\d+\.\d+\.\d+)', lambda m: m.group(1) + "é".encode(), b)
    yield "mb-versions-before", re.sub(rb'(\d+\.\d+\.\d+)', lambda m: "😀".encode() + m.group(1), b)
    yield "mb-hashes", re.sub(rb'(sha\d+[-:=])', lambda m: m.group(1) + "：".encode(), b)
    yield "mb-indent", re.sub(rb'(?m)^( +)', lambda m: "\u3000".encode() + m.group(1)[1:], b)
    yield "nbsp-indent", re.sub(rb'(?m)^( +)', lambda m: "\u00a0".encode() * len(m.group(1)), b)


def trunc_muts(b):
    """The file cut short at every place its character class changes (FZ_KINDS=trunc): the
    cut alone, and the cut with a newline after it. At most FZ_MAX cuts, evenly spread."""
    def cls(c):
        return 0 if chr(c).isalnum() or c >= 0x80 else (1 if c in b" \t\r\n" else 2)
    cuts = [k for k in range(1, len(b)) if cls(b[k - 1]) != cls(b[k]) or cls(b[k]) == 2]
    if len(cuts) > MAXB:
        step = len(cuts) / MAXB
        cuts = sorted({cuts[int(i * step)] for i in range(MAXB)})
    for k in cuts:
        if b[k] & 0xC0 == 0x80:
            continue
        yield f"trunc@{k}", b[:k]
        yield f"trunc+nl@{k}", b[:k] + b"\n"


JVALS = [None, 0, True, "", [], {}, "é", "：x", "a" * 70000, 18446744073709551616]


def json_muts(b):
    try:
        doc = json.loads(b.decode("utf-8"))
    except Exception:
        return
    paths = []

    def walk(v, path):
        if len(paths) > 600:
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
    picks = paths if len(paths) <= 18 else paths[:6] + rng.sample(paths[6:], 12)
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
        d = json.loads(b.decode("utf-8"))
        cur = d
        for seg in path[:-1]:
            cur = cur[seg]
        if isinstance(cur, dict):
            v = cur.pop(path[-1])
            yield "json:" + "/".join(map(str, path)) + "=gone", json.dumps(d, indent=2).encode()
            cur["é" + str(path[-1])] = v
            yield "json:" + "/".join(map(str, path)) + "=rekey", json.dumps(d, indent=2).encode()


if os.environ.get("FZ_BASE") == "pinned":
    # the base is the project after one wet hosted scan (its lock pins the patches)
    pinned = os.path.join(base, "pinned", "project")
    shutil.rmtree(pinned, ignore_errors=True)
    shutil.copytree(pristine, pinned, symlinks=True)
    p = subprocess.run([cli, "scan", "--json", "--cwd", pinned], env=env, capture_output=True, timeout=300, cwd=pinned)
    print(pm, "pinned base: scan exit", p.returncode, flush=True)
    if CHANGED_ONLY:
        # with no file named: the files the scan wrote or changed, plus the scan's own under .socket
        files = []
        for root, dirs, fs in os.walk(pinned):
            rel = os.path.relpath(root, pinned)
            dirs[:] = [d for d in dirs if d not in SKIP]
            for f in fs:
                r = os.path.normpath(os.path.join(rel, f))
                a, b = os.path.join(pinned, r), os.path.join(pristine, r)
                if not os.path.exists(b) or open(a, "rb").read() != open(b, "rb").read():
                    files.append(r)
        files.sort()
        print(pm, "files the scan wrote:", files, flush=True)
    pristine = pinned
reset()
control = cycle()
out = open(outp, "a")
out.write(json.dumps({"pm": pm, "file": None, "mut": "control", "res": control}) + "\n")
print(pm, "control:", {c: (r["exit"], r["status"], r["codes"], r["secs"]) for c, r in control.items()}, flush=True)
if any(r["bad"] for r in control.values()):
    print(pm, "the control is not clean; stopping", flush=True)
    out.close()
    sys.exit(2)
total = bad = 0
for f in files:
    orig = open(os.path.join(pristine, f), "rb").read()
    rng = random.Random(len(orig))
    exits = {c: {} for c in CMDS}
    nbad = 0
    seen = set()
    if os.environ.get("FZ_KINDS") == "trunc":
        muts = list(trunc_muts(orig))
    else:
        muts = list(whole_muts(orig)) + list(byte_muts(orig, rng)) + list(json_muts(orig))
    for mid, data in muts:
        if ONLY and ONLY not in mid:
            continue
        if data == orig or data in seen:
            continue
        seen.add(data)
        reset()
        open(os.path.join(work, f), "wb").write(data)
        res = cycle()
        total += 1
        for c, r in res.items():
            exits[c][r["exit"]] = exits[c].get(r["exit"], 0) + 1
        if any(r["bad"] for r in res.values()):
            bad += 1
            nbad += 1
            out.write(json.dumps({"pm": pm, "file": f, "mut": mid, "res": res}) + "\n")
            out.flush()
    print(f"{pm} {f}: {len(seen)} mutations, exits {exits}, recorded {nbad}", flush=True)
reset()
after = cycle()
print(pm, "control again:", {c: (r["exit"], r["status"]) for c, r in after.items()},
      "same:", all(after[c]["exit"] == control[c]["exit"] for c in CMDS))
reset()
print(f"{pm} total {total} mutations, {bad} recorded")
out.close()
