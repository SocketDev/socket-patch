#!/usr/bin/env python3
"""mkwheel.py <dir> <name> <version> <tag>: a one-module wheel whose module says <tag>."""
import base64, hashlib, os, sys, zipfile
out, name, version, tag = sys.argv[1:5]
mod = name.replace("-", "_").replace(".", "_").lower()
files = {
    f"{mod}/__init__.py": f"TAG = {tag!r}\n",
    f"{mod}-{version}.dist-info/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
    f"{mod}-{version}.dist-info/WHEEL": "Wheel-Version: 1.0\nGenerator: mkwheel\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
}
record = []
for p, t in files.items():
    d = base64.urlsafe_b64encode(hashlib.sha256(t.encode()).digest()).rstrip(b"=").decode()
    record.append(f"{p},sha256={d},{len(t.encode())}")
record.append(f"{mod}-{version}.dist-info/RECORD,,")
files[f"{mod}-{version}.dist-info/RECORD"] = "\n".join(record) + "\n"
os.makedirs(out, exist_ok=True)
path = os.path.join(out, f"{mod}-{version}-py3-none-any.whl")
with zipfile.ZipFile(path, "w") as z:
    for p, t in files.items():
        z.writestr(zipfile.ZipInfo(p, (2020, 1, 1, 0, 0, 0)), t)
print(path)
