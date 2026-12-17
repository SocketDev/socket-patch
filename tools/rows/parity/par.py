#!/usr/bin/env python3
"""Disk hosted scan beside the in-memory hosted engine, over one project.

usage: par.py <label> <pristine dir> <port> [--keep <dir>] [-- extra scan flags]

Copies the project (no .git, no node_modules), runs `scan --mode hosted
--json --yes` in a `git init` copy, runs `hosted-bundle` over the same
files, and compares: files written (bytes), files deleted, warning codes,
pinned and skipped purls. Prints one line per difference and a verdict.
`--keep <dir>` leaves the disk run's project there: the state for the next
row. PAR_DUMP=<dir> keeps both results and the files each wrote. The binary
is $SP_BIN, else $ROWS_HOME/sp-main.
"""
import base64, json, os, shutil, subprocess, sys, tempfile

BIN = os.environ.get("SP_BIN") or os.path.join(os.environ["ROWS_HOME"], "sp-main")
label, pristine, port = sys.argv[1], os.path.abspath(sys.argv[2]), sys.argv[3]
flat = label.replace("/", "_")
rest = sys.argv[4:]
keep = None
if rest[:1] == ["--keep"]:
    keep, rest = rest[1], rest[2:]
extra = rest[1:] if rest[:1] == ["--"] else []
api = f"http://127.0.0.1:{port}"
SKIP = {".git", "node_modules"}


def tree(root):
    out = {}
    for d, ds, fs in os.walk(root):
        ds[:] = [x for x in ds if x not in SKIP]
        for f in fs:
            p = os.path.join(d, f)
            if os.path.islink(p):
                continue
            out[os.path.relpath(p, root)] = open(p, "rb").read()
    return out


before = tree(pristine)
work = keep or tempfile.mkdtemp(prefix="par-")
if os.path.exists(work):
    shutil.rmtree(work)
shutil.copytree(pristine, work, ignore=shutil.ignore_patterns(*SKIP))
subprocess.run(["git", "init", "-q", work], check=True)
env = dict(os.environ, SOCKET_API_URL=api, SOCKET_API_TOKEN="tok", SOCKET_ORG_SLUG="acme",
           SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", SOCKET_TELEMETRY_DISABLED="1",
           SOCKET_PATCH_SERVER_URL=api, HOME=work + "/.home")
for k in ("CI", "SOCKET_JSON"):
    env.pop(k, None)
os.makedirs(work + "/.home", exist_ok=True)
disk = subprocess.run([BIN, "scan", "--mode", "hosted", "--json", "--yes", "--cwd", work] + extra,
                      env=env, capture_output=True, text=True)
shutil.rmtree(work + "/.home", ignore_errors=True)
after = tree(work)
try:
    dj = json.loads(disk.stdout)
except Exception:
    dj = {"status": "unparsed", "raw": disk.stdout[:300], "err": disk.stderr[:300]}
d_changed = {p: c for p, c in after.items() if before.get(p) != c}
d_deleted = sorted(p for p in before if p not in after)
d_warn = sorted({w.get("code") for w in dj.get("warnings", [])})
d_pinned = sorted({e["purl"] for e in dj.get("events", []) if e.get("action") in ("applied", "updated")})
d_skipped = sorted({(e.get("purl"), e.get("errorCode") or e.get("reason") or e.get("action"))
                    for e in dj.get("events", []) if e.get("action") in ("skipped", "failed")})

files, binary = {}, {}
for p, c in before.items():
    try:
        files[p] = c.decode("utf-8")
    except UnicodeDecodeError:
        binary[p] = base64.b64encode(c).decode()
bundle = {"files": files}
if binary:
    bundle["binaryFiles"] = binary
flags = []
for f in extra:
    if f in ("--no-trust-lockfile-config", "--no-npm-allow-remote-config", "--dry-run"):
        flags.append(f)
mem = subprocess.run([BIN, "hosted-bundle", "--api-url", api, "--api-token", "tok", "--org", "acme"] + flags,
                     input=json.dumps(bundle), env=env, capture_output=True, text=True)
try:
    mj = json.loads(mem.stdout)
except Exception:
    mj = {"status": "unparsed", "raw": mem.stdout[:300], "err": mem.stderr[:300]}
m_changed = {f["path"]: f["content"].encode() for f in mj.get("changedFiles", [])}
for f in mj.get("changedBinaryFiles", []):
    m_changed[f["path"]] = base64.b64decode(f["content"])
m_deleted = sorted(mj.get("deletedFiles", []))
m_warn = sorted({w.get("code") for w in mj.get("warnings", [])} |
                {w.get("code") for p in mj.get("projects", []) for w in (p.get("redirect") or {}).get("warnings", [])})
m_pinned = sorted({r["purl"] for p in mj.get("projects", []) for r in p.get("redirected", [])})
m_skipped = sorted({(s.get("purl"), s.get("code") or s.get("reason")) for p in mj.get("projects", [])
                    for s in (p.get("redirect") or {}).get("skipped", [])})

diffs = []
for p in sorted(set(d_changed) | set(m_changed)):
    a, b = d_changed.get(p), m_changed.get(p)
    if a is None:
        diffs.append(f"file {p}: written by memory only ({len(b)} bytes)")
    elif b is None:
        diffs.append(f"file {p}: written by disk only ({len(a)} bytes)")
    elif a != b:
        diffs.append(f"file {p}: bytes differ (disk {len(a)}, memory {len(b)})")
if d_deleted != m_deleted:
    diffs.append(f"deleted: disk {d_deleted} memory {m_deleted}")
if d_warn != m_warn:
    diffs.append(f"warnings: disk only {sorted(set(d_warn) - set(m_warn))} memory only {sorted(set(m_warn) - set(d_warn))}")
if d_pinned != m_pinned:
    diffs.append(f"pinned: disk only {sorted(set(d_pinned) - set(m_pinned))} memory only {sorted(set(m_pinned) - set(d_pinned))}")
if [s[0] for s in d_skipped] != [s[0] for s in m_skipped]:
    diffs.append(f"skipped: disk {d_skipped} memory {m_skipped}")
status = f"disk exit {disk.returncode} {dj.get('status')} / memory exit {mem.returncode} {mj.get('status', 'ok')}"
err = ""
if "error" in dj:
    err += f" disk error {dj['error'].get('code')}"
if "error" in mj:
    err += f" memory error {mj['error'].get('code')}: {mj['error'].get('message', '')[:160]}"
print(f"[{label}] {status}{err}; disk wrote {sorted(d_changed)}; pinned {len(d_pinned)}/{len(m_pinned)}; "
      f"warnings {d_warn}; {'SAME' if not diffs else 'DIFFERENT'}")
for d in diffs:
    print(f"   - {d}")
if os.environ.get("PAR_DUMP"):
    out = os.environ["PAR_DUMP"]
    os.makedirs(out, exist_ok=True)
    json.dump(dj, open(f"{out}/{flat}.disk.json", "w"), indent=1)
    json.dump(mj, open(f"{out}/{flat}.mem.json", "w"), indent=1)
    for p, c in d_changed.items():
        os.makedirs(os.path.dirname(f"{out}/{flat}.disk/{p}"), exist_ok=True)
        open(f"{out}/{flat}.disk/{p}", "wb").write(c)
    for p, c in m_changed.items():
        os.makedirs(os.path.dirname(f"{out}/{flat}.mem/{p}"), exist_ok=True)
        open(f"{out}/{flat}.mem/{p}", "wb").write(c)
if not keep:
    shutil.rmtree(work, ignore_errors=True)
