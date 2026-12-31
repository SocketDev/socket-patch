#!/usr/bin/env python3
"""uncov.py <lcov> [<path-substring> ...]: production lines no test executed (in-file test modules left out).

Reads an LCOV export (llvm-cov export -format=lcov) and prints, per source
file under crates/socket-patch-{core,cli}/src that is not a test file, the
line and function totals, then (for files matching a path substring given
on the command line) each run of consecutive unexecuted lines and each
function that was never entered. With no substring: the per-file table only,
sorted by unexecuted lines.
"""
import re, sys, collections

lcov = sys.argv[1]
wanted = sys.argv[2:]
files = {}
cur = None
for line in open(lcov, errors="replace"):
    line = line.rstrip("\n")
    if line.startswith("SF:"):
        cur = files.setdefault(line[3:], {"da": {}, "fn": {}, "fnda": collections.Counter()})
    elif cur is None:
        continue
    elif line.startswith("DA:"):
        n, c = line[3:].split(",")[:2]
        n = int(n); c = int(c)
        cur["da"][n] = cur["da"].get(n, 0) + c
    elif line.startswith("FN:"):
        parts = line[3:].split(",")
        cur["fn"][parts[-1]] = int(parts[0])
    elif line.startswith("FNDA:"):
        c, name = line[5:].split(",", 1)
        cur["fnda"][name] += int(c)
    elif line == "end_of_record":
        cur = None

def production(path):
    if "/crates/socket-patch-core/src/" not in path and "/crates/socket-patch-cli/src/" not in path:
        return False
    base = path.rsplit("/", 1)[-1]
    if re.search(r"(_tests?\.rs$|^tests?\.rs$|test_support|test_rng|test_env)", base):
        return False
    if "/tests/" in path or "/test_support/" in path:
        return False
    return True

def test_cut(path):
    """The line of the first in-file test module (`#[cfg(test)]` over `mod x {`): lines from it on are test code."""
    try: src = open(path, errors="replace").read().split("\n")
    except OSError: return 10**9
    return next((i + 1 for i, l in enumerate(src) if re.match(r"\s*#\[cfg\(test\)\]", l) and i + 1 < len(src)
                 and re.match(r"\s*(pub(\(crate\))? )?mod \w+ \{", src[i + 1])), 10**9)

rows = []
for path, d in files.items():
    if not production(path):
        continue
    cut = test_cut(path)
    d["da"] = {n: c for n, c in d["da"].items() if n < cut}
    d["fn"] = {name: line for name, line in d["fn"].items() if line < cut}
    total = len(d["da"]); miss = sum(1 for c in d["da"].values() if c == 0)
    fns = len(d["fn"]); fmiss = sum(1 for name in d["fn"] if d["fnda"][name] == 0)
    rows.append((miss, total, fmiss, fns, path))
rows.sort(reverse=True)
tl = sum(r[1] for r in rows); tm = sum(r[0] for r in rows)
print(f"production files {len(rows)}; lines {tl}, unexecuted {tm} ({100.0*tm/max(tl,1):.2f}%)")
if not wanted:
    for miss, total, fmiss, fns, path in rows[:80]:
        short = path.split("/crates/")[-1]
        print(f"{miss:6d} of {total:6d} lines  {fmiss:4d} of {fns:5d} fns  {short}")
    sys.exit(0)
for miss, total, fmiss, fns, path in sorted(rows, key=lambda r: r[4]):
    if not any(w in path for w in wanted):
        continue
    d = files[path]
    short = path.split("/crates/")[-1]
    print(f"\n== {short}: {miss} of {total} lines, {fmiss} of {fns} fns unexecuted")
    src = open(path, errors="replace").read().split("\n")
    lines = sorted(n for n, c in d["da"].items() if c == 0)
    runs = []
    for n in lines:
        if runs and n - runs[-1][1] <= 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    for a, b in runs:
        text = src[a - 1].strip()[:110] if a - 1 < len(src) else ""
        print(f"  {a}-{b} ({b - a + 1}): {text}")
