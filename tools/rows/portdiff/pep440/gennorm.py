#!/usr/bin/env python3
"""norm<TAB>spelling and `eq a`<TAB>b lines: many spellings of a few versions."""
import itertools, random, sys
random.seed(7)
rel = ["1", "1.0", "1.0.0", "01.0", "1.00", "1.2", "1.02", "1.2.0", "1.10", "2015.04.28", "0", "0.0", "00", "1.0.0.0.0", "10", "1.1"]
pre = ["", "a", "a1", "A1", ".a1", "-a1", "_a1", "a.1", "a-1", "a_1", "alpha", "alpha1", "ALPHA1", "b2", "beta2", ".beta.2", "c1", "rc1", "RC1", "-rc.1", "pre1", "preview1", "rc01", "rc"]
post = ["", ".post1", "post1", "-post1", "_post1", ".post", ".post.1", "-1", ".rev1", "r1", ".r1", "-r1", ".post01", "POST1", "-01"]
dev = ["", ".dev1", "dev1", "-dev1", "_dev1", ".dev", ".dev.1", ".DEV1", ".dev01"]
local = ["", "+local", "+Local", "+local.1", "+local-1", "+local_01", "+1", "+001", "+abc.DEF", "+a..b", "+", "+a+b", "+a b"]
pfx = ["", "v", "V", "1!", "0!", "01!", "v1!", " ", "\t", "="]
sfx = ["", " ", "\n", ".", "-", ".*", "x"]
out = set()
for r in rel:
    for p in pre:
        for q in ["", ".post1", "-1", ".dev1", ".post1.dev2"]:
            out.add(r + p + q)
for _ in range(6000):
    out.add(random.choice(pfx) + random.choice(rel) + random.choice(pre) + random.choice(post) + random.choice(dev) + random.choice(local) + random.choice(sfx))
odd = ["", "1.0.", ".1", "1..0", "1.0a1b2", "1.0rc1rc2", "1.0.post1.post2", "1.0.dev1.dev2", "1.0.dev1.post1", "1.0.post1a1", "１.0", "1.0\u00a0", "\u20031.0", "1.0+\u212a", "1.0+k", "1.0a\u0661", "1.0\u0660", "1e3", "1.0-", "1.0--1", "1.0-1-2", "1.0.post-1", "1.0-post-1", "1.0-post", "1.0-r", "1.0-rev", "1.0rev", "1.0-a", "1.0.a", "1.0.b.1", "1.0.c", "1.0preview", "1.0pre-1", "1.0.final", "1.0ga", "latest", "*", "1.*", "==1.0", "1!", "!1.0", "1!!1.0", "-1", "+1", "1.0+", "1.0+.a", "1.0+a.", "99999999999999999999999.0", "1.0rc99999999999999999999999", "1" + ".0" * 60]
out.update(odd)
out = sorted(x for x in out if "\n" not in x and "\t" not in x and "\r" not in x)
with open(sys.argv[1], "w", encoding="utf-8") as f:
    for v in out:
        if "\n" in v or (v.startswith("\t")):
            continue
        f.write(f"norm\t{v}\n")
    eqs = random.sample(out, 500)
    base = ["1.0", "1", "1.0.0", "1.0a1", "1.0rc1", "1.0.post1", "1.0.dev1", "1.0+local", "1!1.0", "1.2", "1.10", "2015.4.28", "0", "1.0.post1.dev2", "1.0a1.post1", "1.0+local.1", "1.0+1"]
    for a in base:
        for b in eqs + base:
            if " " in a:
                continue
            f.write(f"eq {a}\t{b}\n")
