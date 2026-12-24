#!/usr/bin/env python3
"""bundle.py <checkout>: the tracked text files of a git checkout as the
JSON bundle the in-memory hosted engine reads on stdin."""
import json, subprocess, sys, os
root = sys.argv[1]
files = {}
for rel in subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True).stdout.split("\n"):
    if rel:
        try: files[rel] = open(os.path.join(root, rel), encoding="utf-8").read()
        except Exception: pass
json.dump({"files": files}, sys.stdout)
