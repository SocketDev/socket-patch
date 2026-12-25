#!/usr/bin/env python3
"""Compare two labels' outputs after normalizing paths, times and ids. usage: cmp.py <work> <a> <b> [-v]"""
import os, re, sys, difflib
W, A, B = sys.argv[1:4]; verbose = "-v" in sys.argv
def norm(text, label):
    text = text.replace(f"{W}/{label}", "<W>").replace(os.path.realpath(W) + f"/{label}", "<W>")
    text = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?", "<TS>", text)
    text = re.sub(r"urn:uuid:[0-9a-f-]{36}", "urn:uuid:<ID>", text)
    text = re.sub(r"\b\d+(\.\d+)?\s?(ms|µs|s)\b", "<DUR>", text)
    text = re.sub(r"socket-patch \d+\.\d+\.\d+", "socket-patch <VER>", text)
    return text
names = sorted(set(os.listdir(f"{W}/out/{A}")) | set(os.listdir(f"{W}/out/{B}")))
same = differ = 0
for n in names:
    pa, pb = f"{W}/out/{A}/{n}", f"{W}/out/{B}/{n}"
    ta = norm(open(pa, errors="replace").read(), A) if os.path.exists(pa) else "<absent>"
    tb = norm(open(pb, errors="replace").read(), B) if os.path.exists(pb) else "<absent>"
    if ta == tb: same += 1; continue
    differ += 1
    d = list(difflib.unified_diff(ta.splitlines(), tb.splitlines(), A, B, lineterm="", n=0))
    print(f"== {n}: {sum(1 for l in d if l[:1] in '+-' and l[:3] not in ('+++', '---'))} changed lines")
    for l in d[2:(60 if verbose else 14)]: print("   ", l[:260])
print(f"FILES {len(names)} same {same} differ {differ}")
