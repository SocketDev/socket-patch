#!/usr/bin/env python3
"""policy_modes.py <pm>...: the exclusions of policy_rows.py on the fresh fixture, for the other
ways `scan` runs (vendored, agent, each dry run) and for `get`, which the contract says ignores
the policy and warns `policy_bypassed`."""
import json, os, shutil, subprocess, sys
S = os.environ["ROWS_HOME"]; HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(HERE + "/policy_rows.py").read().split("OTHER = ")[0])
for pm in sys.argv[1:]:
    fx = f"{S}/fx/{pm}/{pm}-hosted/work/project"
    out = f"{S}/runs/pmodes-{pm}"; shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
    rc, o, e = sp(pm, fx, "scan", "--dry-run", "--json")
    purls = [p["purl"] for p in json.loads(o)["packages"]]
    eco = purls[0].split(":")[1].split("/")[0]; other = "npm" if eco != "npm" else "pypi"
    yml = lambda body: "version: 2\npatches:\n" + body
    variants = [
        ("--min-severity critical", ["--min-severity", "critical"], None),
        ("ignorePackages", [], yml("  ignorePackages:\n" + "".join(f'    - "{p}"\n' for p in purls))),
        ("enabled: false", [], yml("  enabled: false\n")),
        (f"ecosystems: [{other}]", [], yml(f"  ecosystems: [{other}]\n")),
    ]
    cmds = [["scan", "--mode", "vendored", "--yes", "--json"], ["scan", "--mode", "vendored", "--dry-run", "--json"],
            ["scan", "--mode", "agent", "--yes", "--json"], ["scan", "--mode", "agent", "--dry-run", "--json"],
            ["scan", "--dry-run", "--json"], ["get", purls[0], "--yes", "--json"]]
    n = 0
    for label, flags, extra in variants:
        for cmd in cmds:
            if cmd[0] == "get" and flags: continue
            n += 1; d = f"{out}/p{n}"; shutil.copytree(fx, d, symlinks=True)
            if extra: open(d + "/socket.yml", "w").write(extra)
            ref = f"{out}/ref{n}"; shutil.copytree(d, ref, symlinks=True)
            rc, o, e = sp(pm, d, *cmd, *flags)
            open(f"{out}/{n}.out", "w").write(o); open(f"{out}/{n}.err", "w").write(e)
            try: doc = json.loads(o)
            except Exception: print(f"{pm:12} {label:24} {' '.join(cmd[:4]):34} rc={rc} NOT JSON {o[:80]!r} {e[:160]!r}"); continue
            ch = changed(ref, d); acts = {}
            for ev in doc.get("events", []): acts[ev["action"]] = acts.get(ev["action"], 0) + 1
            pol = doc.get("policy") or {}
            warn = sorted(set(w.get("code") for w in doc.get("warnings", [])))
            flag = ""
            if cmd[0] == "scan" and (ch or rc != 0 or acts): flag = "  <-- "
            if cmd[0] == "get" and "policy_bypassed" not in warn: flag = "  <-- no policy_bypassed"
            print(f"{pm:12} {label:24} {' '.join(c for c in cmd if c not in ('--yes','--json') and not c.startswith('pkg:')):30} rc={rc} status={doc.get('status')} events={acts} filtered={len(pol.get('filtered', []))} warn={warn} changed={ch[:4]}{flag}")
            shutil.rmtree(ref); shutil.rmtree(d)
