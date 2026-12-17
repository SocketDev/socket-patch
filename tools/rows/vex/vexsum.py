#!/usr/bin/env python3
"""vexsum.py <tool dir>...: one line per row of vexwd.sh.

For each row: the host command's exit, what is at the `--vex` path
(absent, the bytes the row started with, or rewritten), its statements
(status and the subcomponent purls), the oracle's exit and statements,
and the hosted pins the tree holds. A row is flagged when
  STALE-FAIL  the run failed and the document it started with is still there
  STALE-OK    the run exited 0 and left the bytes it started with while
              the oracle fails or says otherwise
  DIFFERS     the run exited 0 and wrote statements that are not the oracle's
"""
import json, os, re, sys

ROWS = ["s1", "r", "s2", "g", "n", "a", "ag"]
START = {"s1": None, "r": "s1", "s2": "s1", "g": "s1", "n": "s1", "a": "s1", "ag": "s1"}


def statements(path):
    try:
        doc = json.load(open(path))
    except Exception:
        return None
    out = []
    for s in doc.get("statements", []):
        subs = []
        for p in s.get("products", []):
            subs += [c.get("@id") for c in p.get("subcomponents", [])]
        out.append((s.get("vulnerability", {}).get("name"), s.get("status"), tuple(sorted(subs))))
    return sorted(out, key=repr)


def brief(st):
    if st is None:
        return "-"
    if not st:
        return "(no statements)"
    by = {}
    for _, status, subs in st:
        by.setdefault(status, set()).update(subs)
    return "; ".join("%s x%d [%s]" % (k, sum(1 for s in st if s[1] == k), ",".join(sorted(v))[:60]) for k, v in sorted(by.items()))


def read(path):
    try:
        return open(path, "rb").read()
    except OSError:
        return None


flagged = 0
for d in sys.argv[1:]:
    tool = os.path.basename(d.rstrip("/"))
    for row in ROWS:
        code = read(os.path.join(d, row + ".code"))
        if code is None:
            continue
        code = int(code)
        ocode = int(read(os.path.join(d, row + ".ocode")) or b"-1")
        now = read(os.path.join(d, row + ".doc"))
        start = read(os.path.join(d, START[row] + ".doc")) if START[row] else None
        st = statements(os.path.join(d, row + ".doc")) if now is not None else None
        ost = statements(os.path.join(d, row + ".oracle.json"))
        what = "absent" if now is None else ("start bytes" if now == start else "rewritten")
        flag = ""
        if code != 0 and now is not None and now == start:
            flag = "STALE-FAIL"
        elif code == 0 and now is not None and now == start and (ocode != 0 or ost != st):
            flag = "STALE-OK"
        elif code == 0 and now is not None and now != start and ost != st:
            flag = "DIFFERS"
        elif code == 0 and now is None and ocode == 0 and ost:
            flag = "MISSING"
        if flag:
            flagged += 1
        try:
            env = json.load(open(os.path.join(d, row + ".json")))
        except Exception:
            env = {}
        warn = sorted({w.get("code") for w in env.get("warnings", []) if isinstance(w, dict)})
        vexw = sorted({w.get("code") for w in (env.get("vex") or {}).get("warnings", []) if isinstance(w, dict)})
        err = (env.get("error") or {}).get("code")
        print("%-13s %-3s exit %d %-8s doc %-11s %-58s | oracle %d %-58s | %s%s%s %s" % (
            tool, row, code, env.get("status", "?"), what, brief(st), ocode, brief(ost),
            ("err=%s " % err) if err else "", ("warn=%s " % ",".join(warn)) if warn else "",
            ("vexwarn=%s" % ",".join(vexw)) if vexw else "", flag))
print("flagged: %d" % flagged)
