#!/usr/bin/env python3
"""Rows around the blob store on one binary: damage a blob between two
commands and report what each command says and what is on disk."""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import layouts as L

BIN, WORK = sys.argv[1], sys.argv[2]
BH, AH = L.gsha(L.BEFORE), L.gsha(L.AFTER)

def run(root, home, args):
    env = {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
           "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home,
           "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    p = subprocess.run([BIN] + args, cwd=root, env=env, capture_output=True, text=True, timeout=120)
    return p

def brief(p):
    try:
        d = json.loads(p.stdout)
        ev = ",".join(f"{e.get('action')}{'/' + e['errorCode'] if e.get('errorCode') else ''}" for e in d.get("events", []))
        w = [w.get("code") for w in d.get("warnings", [])] if isinstance(d.get("warnings"), list) else []
        err = (d.get("error") or {}).get("code") if isinstance(d.get("error"), dict) else None
        gc = d.get("gc") or {}
        return f"exit {p.returncode} {d.get('status')} [{ev}]" + (f" warn={w}" if w else "") + (f" err={err}" if err else "") + (f" gc.removedBlobs={gc.get('removedBlobs')}" if gc else "")
    except Exception:
        return f"exit {p.returncode} (text) out={p.stdout[:200]!r} err={p.stderr[:300]!r}"

def state(root, rel="node_modules/left-pad/index.js"):
    p = os.path.join(root, rel)
    if not os.path.exists(p): return "absent"
    b = open(p, "rb").read()
    return "PATCHED" if b == L.AFTER else "original" if b == L.BEFORE else f"OTHER({b[:30]!r})"

def blobs(root):
    d = os.path.join(root, ".socket/blobs")
    if not os.path.isdir(d): return "no blobs dir"
    names = {BH: "before", AH: "after"}
    return ",".join(sorted(names.get(n, n[:8]) for n in os.listdir(d))) or "none"

def records(root):
    try: return sorted(json.load(open(os.path.join(root, ".socket/manifest.json")))["patches"])
    except Exception as e: return f"manifest: {e}"

def row(name, layout, steps, show=False):
    base = os.path.join(WORK, name); shutil.rmtree(base, ignore_errors=True)
    root, home = os.path.join(base, "proj"), os.path.join(base, "home"); os.makedirs(root); os.makedirs(home)
    L.LAYOUTS[layout](root) if isinstance(layout, str) else layout(root)
    print(f"== {name}")
    for step in steps:
        if callable(step):
            step(root); print(f"   (damage: {step.__name__})"); continue
        p = run(root, home, step)
        print(f"   {' '.join(step):48} {brief(p)} | copy {state(root)} | blobs {blobs(root)} | records {records(root)}")
        if show: print("      stdout:", p.stdout[-1500:], "\n      stderr:", p.stderr[-800:])

def corrupt_before(root): L.put(f"{root}/.socket/blobs/{BH}", b"not the original\n")
def empty_before(root): L.put(f"{root}/.socket/blobs/{BH}", b"")
def drop_before(root): os.remove(f"{root}/.socket/blobs/{BH}")
def drop_after(root): os.remove(f"{root}/.socket/blobs/{AH}")
def before_is_dir(root): os.remove(f"{root}/.socket/blobs/{BH}"); os.makedirs(f"{root}/.socket/blobs/{BH}")
def before_links_to_after(root): os.remove(f"{root}/.socket/blobs/{BH}"); os.symlink(AH, f"{root}/.socket/blobs/{BH}")
def swap_blobs(root):
    L.put(f"{root}/.socket/blobs/{BH}", L.AFTER); L.put(f"{root}/.socket/blobs/{AH}", L.BEFORE)

APPLY = ["apply", "--offline", "--json"]; RB = ["rollback", "--offline", "--yes", "--json"]
RM = ["remove", "left-pad", "--yes", "--offline", "--json"]; CHECK = ["apply", "--check", "--offline", "--json"]
REPAIR = ["repair", "--offline", "--json"]

def shared(d):
    L.root_pkg(d, {"left-pad": "1.3.0", "right-pad": "1.0.0"})
    L.lock(d, {"node_modules/left-pad": L.LP, "node_modules/right-pad": {"version": "1.0.0"}})
    L.pkg(f"{d}/node_modules/left-pad"); L.pkg(f"{d}/node_modules/right-pad", "right-pad", "1.0.0")
    L.stage(f"{d}/.socket"); L.stage(f"{d}/.socket", purl="pkg:npm/right-pad@1.0.0", uuid="33333333-3333-4333-8333-333333333333")

rows = {
 "rollback, before blob corrupt": ("plain", [APPLY, corrupt_before, RB, CHECK]),
 "rollback, before blob empty": ("plain", [APPLY, empty_before, RB]),
 "rollback, before blob gone": ("plain", [APPLY, drop_before, RB]),
 "rollback, before blob a directory": ("plain", [APPLY, before_is_dir, RB]),
 "rollback, before blob links to the after blob": ("plain", [APPLY, before_links_to_after, RB]),
 "rollback, blobs swapped": ("plain", [APPLY, swap_blobs, RB]),
 "rollback, after blob gone": ("plain", [APPLY, drop_after, RB]),
 "remove, before blob corrupt": ("plain", [APPLY, corrupt_before, RM]),
 "remove, before blob gone": ("plain", [APPLY, drop_before, RM]),
 "repair, before blob corrupt": ("plain", [APPLY, corrupt_before, REPAIR, RB]),
 "repair, after blob corrupt": ("corrupt_after_blob", [REPAIR, APPLY]),
 "apply, blobs swapped": ("plain", [swap_blobs, APPLY, CHECK]),
 "shared blobs, remove one then roll the other back": (shared, [APPLY, RM, ["rollback", "--offline", "--yes", "--json"]]),
 "shared blobs, roll one back then apply check": (shared, [APPLY, ["rollback", "right-pad", "--offline", "--yes", "--json"], CHECK, RB]),
}
only = sys.argv[3:]
for name, (layout, steps) in rows.items():
    if only and not any(o in name for o in only): continue
    row(name, layout, steps, show=bool(os.environ.get("SHOW")))
