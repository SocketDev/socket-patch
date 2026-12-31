#!/usr/bin/env python3
"""earlyret.py <lcov> [<lcov> ...]: test functions that were entered and left most of their body unexecuted.

For every `#[test]`-like function (the attribute within four lines above `fn`), in every source file
of the LCOV exports: the function's lines (to the closing brace at the fn's indentation), how many
have a count, how many of those are zero. Prints those entered (first counted line > 0) with at
least MIN_MISS unexecuted lines and at least FRAC of the body unexecuted, with the last executed line.
"""
import re, sys, os
MIN_MISS = int(os.environ.get("MIN_MISS", "6")); FRAC = float(os.environ.get("FRAC", "0.5"))
da = {}
for lcov in sys.argv[1:]:
    cur = None
    for line in open(lcov, errors="replace"):
        if line.startswith("SF:"): cur = da.setdefault(line[3:].strip(), {})
        elif line.startswith("DA:") and cur is not None:
            n, c = line[3:].split(",")[:2]; cur[int(n)] = cur.get(int(n), 0) + int(c)
        elif line.startswith("end_of_record"): cur = None
out = []
for path, d in da.items():
    if "/crates/socket-patch-" not in path: continue
    try: src = open(path, errors="replace").read().split("\n")
    except OSError: continue
    for i, l in enumerate(src):
        m = re.match(r"^(\s*)(pub(\([a-z]+\))? )?(async )?fn (\w+)\(", l)
        if not m: continue
        attrs = "\n".join(src[max(0, i - 5):i])
        if not re.search(r"#\[(tokio::)?test|#\[test_case|#\[rstest", attrs): continue
        if "#[ignore" in attrs: continue
        indent = m.group(1)
        end = next((j for j in range(i + 1, len(src)) if src[j].startswith(indent + "}") and len(src[j].rstrip()) == len(indent) + 1), None)
        if end is None: continue
        lines = [n for n in range(i + 1, end + 2) if n in d]
        if not lines or d[lines[0]] == 0: continue
        miss = [n for n in lines if d[n] == 0]
        if len(miss) >= MIN_MISS and len(miss) >= FRAC * len(lines):
            last = max(n for n in lines if d[n] > 0)
            out.append((len(miss), len(lines), path.split("/crates/")[-1], i + 1, m.group(5), last, src[last - 1].strip()[:90]))
out.sort(reverse=True)
print(len(out), "test functions entered with most of the body unexecuted")
for miss, total, path, line, name, last, text in out:
    print(f"{miss:4d}/{total:<4d} {path}:{line} {name}  | last executed {last}: {text}")
