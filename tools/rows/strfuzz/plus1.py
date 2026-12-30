#!/usr/bin/env python3
"""List `rfind`/`find`/`position` with a closure or non-ASCII-capable predicate whose index is
then used as `i + 1` (a one-byte step past a character that may be longer)."""
import os, re, sys
pat = re.compile(r'\.(rfind|find)\(\s*(\|[^|]*\||char::|\[[^\]]*\]|&\[)')
for root in sys.argv[1:]:
    for d, _, fs in os.walk(root):
        for f in fs:
            if not f.endswith('.rs') or 'test' in f: continue
            p = os.path.join(d, f)
            L = open(p, encoding='utf-8').read().split('\n')
            end = next((i for i, l in enumerate(L) if l.startswith('#[cfg(test)]')), len(L))
            for i in range(end):
                if pat.search(L[i]):
                    win = ' '.join(L[i:i + 4])
                    if re.search(r'\|\s*\(?\w+\)?\s*\|\s*\w+\s*\+\s*1\b|\+\s*1\s*\.\.|\[\s*\w+\s*\+\s*1', win):
                        print(f"{p}:{i+1}: " + ' '.join(x.strip() for x in L[i:i + 3])[:230])
