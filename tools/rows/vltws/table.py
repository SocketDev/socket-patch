#!/usr/bin/env python3
"""The 28 rows of core `utils/workspace_globs.rs` `vlt_dialects_list_what_vlt_lists` asked of a real vlt.
usage: table.py <work dir> <vlt.js> [<vlt.js> ...]
Per row: a tree packages/{a,b,ab,c,.h} and .gh/x (each a package), vlt.json with the row's `workspaces`,
`vlt install`, `vlt query ':workspace' --view=json`; prints whether the row's directory is listed beside
the table's `current` (D::VLT) and `pre_1_3` columns. Exit 1 when a release differs from `current`."""
import json, os, shutil, subprocess, sys
ROWS = [
 (["packages/+(a|b)"], "packages/a", True, True), (["packages/+(a|b)"], "packages/ab", True, True),
 (["packages/+(a|b)"], "packages/c", False, False), (["packages/@(a|b)"], "packages/b", True, True),
 (["packages/@(a|b)"], "packages/ab", False, False), (["packages/?(a)b"], "packages/ab", True, True),
 (["packages/*(a)"], "packages/a", True, True), (["packages/*(a)"], "packages/b", False, False),
 (["packages/!(a)"], "packages/b", True, True), (["packages/!(a)"], "packages/a", False, False),
 (["packages/(a|b)"], "packages/a", False, False), (["packages/{a,b}"], "packages/a", True, True),
 (["packages/[ab]"], "packages/b", True, True), (["packages/*"], "packages/.h", False, False),
 (["**"], ".gh/x", False, False), (["packages/.h"], "packages/.h", True, True),
 (["!packages/a", "packages/*"], "packages/a", False, True), (["!packages/a", "packages/*"], "packages/b", True, True),
 (["packages/*", "!packages/a"], "packages/a", False, True),
 (["packages/*", "!packages/a", "packages/a"], "packages/a", True, True),
 (["packages/*", "!packages/a", "packages/[a]"], "packages/a", False, True),
 (["!packages/*", "packages/a"], "packages/a", True, True), (["packages/a", "!packages/*"], "packages/a", False, True),
 (["!packages/a", "packages/@(a|b)"], "packages/a", False, True),
 (["!packages/@(a|b)", "packages/a"], "packages/a", True, True),
 (["!!packages/a"], "packages/a", True, False), (["!(apps)/a"], "packages/a", False, True),
 (["packages/*", "!(apps)/a"], "packages/a", True, True),
]
DIRS = ["packages/a", "packages/b", "packages/ab", "packages/c", "packages/.h", ".gh/x"]
work, tools = sys.argv[1], sys.argv[2:]
def listed(js, patterns, tag):
    root = os.path.join(work, tag); shutil.rmtree(root, ignore_errors=True)
    home = os.path.join(root, "home"); proj = os.path.join(root, "proj"); os.makedirs(home); os.makedirs(proj)
    json.dump({"name": "root", "version": "1.0.0"}, open(os.path.join(proj, "package.json"), "w"))
    json.dump({"workspaces": patterns, "config": {"registry": "https://registry.npmjs.org/",
               "registries": {"npm": "https://registry.npmjs.org/"}}}, open(os.path.join(proj, "vlt.json"), "w"))
    for d in DIRS:
        os.makedirs(os.path.join(proj, d))
        json.dump({"name": d.replace("/", "-").replace(".", "dot"), "version": "1.0.0"}, open(os.path.join(proj, d, "package.json"), "w"))
    env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=home + "/.config", XDG_CACHE_HOME=home + "/.cache", XDG_DATA_HOME=home + "/.data", XDG_STATE_HOME=home + "/.state")
    i = subprocess.run(["node", js, "install"], cwd=proj, env=env, capture_output=True, text=True, timeout=120)
    q = subprocess.run(["node", js, "query", ":workspace", "--view=json"], cwd=proj, env=env, capture_output=True, text=True, timeout=120)
    try: rows = json.loads(q.stdout)
    except Exception: return None, (i.returncode, q.returncode, (i.stderr + q.stderr).strip().splitlines()[-1:] )
    locs = set()
    for r in rows:
        loc = (r.get("to") or {}).get("location") or ""
        locs.add(loc[2:] if loc.startswith("./") else loc)
    return locs, (i.returncode, q.returncode, None)
bad = 0
for n, (patterns, d, current, pre) in enumerate(ROWS):
    cells = []
    for t, js in enumerate(tools):
        locs, info = listed(js, patterns, f"r{n}t{t}")
        if locs is None: cells.append(f"ERR{info}"); bad += 1; continue
        got = d in locs
        cells.append(("yes" if got else "no ") + ("" if got == current else "  <-- differs from D::VLT"))
        bad += got != current
    print(f"{n:2} {json.dumps(patterns):52} {d:12} VLT={'yes' if current else 'no ':3} pre1.3={'yes' if pre else 'no ':3} | " + " | ".join(cells), flush=True)
sys.exit(1 if bad else 0)
