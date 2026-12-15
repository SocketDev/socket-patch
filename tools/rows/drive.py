#!/usr/bin/env python3
"""Run one command sequence over every layout with two binaries and
report where they differ.

usage: drive.py <old-bin> <new-bin> <work-dir> [layout ...]
"""
import hashlib, json, os, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import layouts

SEQUENCES = {
    "apply": [["apply", "--offline", "--json"], ["apply", "--check", "--offline", "--json"],
              ["list", "--json"], ["vex", "--offline"],
              ["rollback", "--offline", "--yes", "--json"], ["apply", "--check", "--offline", "--json"]],
    "dry": [["apply", "--dry-run", "--offline", "--json"]],
    "check": [["apply", "--check", "--offline", "--json"]],
    "remove": [["apply", "--offline", "--json"], ["remove", "left-pad", "--yes", "--offline", "--json"],
               ["list", "--json"]],
    "repair": [["repair", "--offline", "--json"], ["apply", "--offline", "--json"],
               ["repair", "--offline", "--json"]],
    "rollback-fresh": [["rollback", "--offline", "--yes", "--json"]],
    "plain-text": [["apply", "--offline"], ["apply", "--check", "--offline"], ["list"],
                   ["rollback", "--offline", "--yes"]],
}


def tree(root):
    out = {}
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for name in sorted(fn + [d for d in dn if os.path.islink(os.path.join(dp, d))]):
            p = os.path.join(dp, name)
            rel = os.path.relpath(p, root)
            if rel.startswith(".socket/apply.lock") or rel.endswith(".lock.tmp"):
                continue
            if os.path.islink(p):
                out[rel] = "-> " + os.readlink(p)
            elif os.path.isfile(p):
                out[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()[:12]
    return out


def norm(text, root):
    text = text.replace(os.path.realpath(root), "<ROOT>").replace(root, "<ROOT>")
    text = re.sub(r'"(durationMs|elapsedMs|generatedAt|timestamp|startedAt|finishedAt)":\s*("[^"]*"|[0-9.]+)', r'"\1": "<t>"', text)
    text = re.sub(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z', "<time>", text)
    text = re.sub(r'"version":\s*"\d+\.\d+\.\d+[^"]*"(?=,?\s*"(command|status)")', '"version": "<v>"', text)
    return text


def run(binary, root, home, args):
    env = {"PATH": os.environ["PATH"], "HOME": home, "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1",
           "SOCKET_NO_UPDATE_CHECK": "1", "NO_COLOR": "1", "CI": "1", "TMPDIR": home,
           "HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    p = subprocess.run([binary] + args, cwd=root, env=env, capture_output=True, text=True, timeout=120)
    return p.returncode, norm(p.stdout, root), norm(p.stderr, root)


def one(binary, tag, work, layout, seq):
    base = os.path.join(work, tag, seq, layout)
    shutil.rmtree(base, ignore_errors=True)
    root = os.path.join(base, "proj")
    home = os.path.join(base, "home")
    os.makedirs(root); os.makedirs(home)
    layouts.LAYOUTS[layout](root)
    steps = []
    for args in SEQUENCES[seq]:
        args = [layouts.TARGET.get(layout, a) if a == "left-pad" else a for a in args]
        code, out, err = run(binary, root, home, args)
        steps.append({"cmd": " ".join(args), "exit": code, "stdout": out, "stderr": err, "tree": tree(root)})
    return [dict(s, stdout=s["stdout"].replace(base, "<BASE>"), stderr=s["stderr"].replace(base, "<BASE>")) for s in steps]


def main():
    old, new, work = sys.argv[1:4]
    names = sys.argv[4:] or list(layouts.LAYOUTS)
    seqs = os.environ.get("SEQS", ",".join(SEQUENCES)).split(",")
    report = {}
    ndiff = 0
    for seq in seqs:
        for layout in names:
            a = one(old, "old", work, layout, seq)
            b = one(new, "new", work, layout, seq)
            report[f"{seq}/{layout}"] = {"old": a, "new": b}
            for sa, sb in zip(a, b):
                kinds = [k for k in ("exit", "stdout", "stderr", "tree") if sa[k] != sb[k]]
                if kinds:
                    ndiff += 1
                    print(f"DIFF {seq}/{layout}: `{sa['cmd']}`: {', '.join(kinds)} (exit {sa['exit']} -> {sb['exit']})")
    json.dump(report, open(os.path.join(work, "report.json"), "w"), indent=1)
    print(f"{len(report)} runs, {ndiff} differing steps")


main()
