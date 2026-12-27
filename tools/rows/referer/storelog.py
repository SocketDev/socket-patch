#!/usr/bin/env python3
"""storelog.py <log>: the requests front.py's store received, each with its
headers, and a count of those that carry a Referer."""
import sys
blocks = []; cur = None
for line in open(sys.argv[1]):
    if line.startswith(("FRONT ", "STORE ")): cur = [line.rstrip()]; blocks.append(cur)
    elif cur is not None: cur.append(line.rstrip())
store = [b for b in blocks if b[0].startswith("STORE")]
for b in store: print("\n".join(x[:220] for x in b))
print(f"store: {len(store)} request(s), {sum(any(h.strip().lower().startswith('referer:') for h in b[1:]) for b in store)} with a Referer; front: {len(blocks) - len(store)} request(s)")
