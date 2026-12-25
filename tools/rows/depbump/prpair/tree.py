#!/usr/bin/env python3
"""A digest of a tree: mode, kind and sha256 (or link target) per path. usage: tree.py <dir> [exclude-substring ...]"""
import hashlib, os, sys
root = sys.argv[1]; skip = sys.argv[2:]
for d, dirs, files in os.walk(root):
    dirs.sort()
    for n in sorted(files + [x for x in dirs if os.path.islink(os.path.join(d, x))]):
        p = os.path.join(d, n); rel = os.path.relpath(p, root)
        if any(s in rel for s in skip): continue
        st = os.lstat(p)
        if os.path.islink(p): print(f"l {rel} -> {os.readlink(p)}")
        else:
            try: h = hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
            except OSError as e: h = "unreadable"
            print(f"{st.st_mode & 0o7777:o} {rel} {h}")
