#!/usr/bin/env python3
"""uncov_grep.py <lcov> <regex> [<path regex>]: unexecuted production lines whose text matches."""
import re, sys
lcov, rx = sys.argv[1], re.compile(sys.argv[2])
prx = re.compile(sys.argv[3]) if len(sys.argv) > 3 else None
cur = None; da = {}
def flush(path, da):
    if not path or "/crates/socket-patch-c" not in path or "/src/" not in path: return
    base = path.rsplit("/", 1)[-1]
    if re.search(r"(_tests?\.rs$|^tests?\.rs$|test_support|test_rng|test_env)", base) or "/tests/" in path: return
    if prx and not prx.search(path): return
    try: src = open(path, errors="replace").read().split("\n")
    except OSError: return
    # the first line of an in-file test module: lines after it are test code
    cut = next((i for i, l in enumerate(src) if re.match(r"\s*#\[cfg\(test\)\]", l) and i + 1 < len(src) and re.match(r"\s*(pub(\(crate\))? )?mod \w+ \{", src[i + 1])), len(src))
    for n in sorted(da):
        if da[n] == 0 and n - 1 < cut and rx.search(src[n - 1]):
            print(f"{path.split('/crates/')[-1]}:{n}: {src[n-1].strip()[:150]}")
for line in open(lcov, errors="replace"):
    if line.startswith("SF:"):
        cur = line[3:].strip(); da = {}
    elif line.startswith("DA:") and cur:
        n, c = line[3:].split(",")[:2]; da[int(n)] = da.get(int(n), 0) + int(c)
    elif line.startswith("end_of_record"):
        flush(cur, da); cur = None
