#!/usr/bin/env python3
"""mkcorp.py <pypi wheel> <out dir>: a PEP 503 index under <out dir>/simple
holding the corp's own build of the wheel: the same name and version, one
line appended to the first .py member and its RECORD line rewritten. With
MKCORP_SAME=1 the index holds the wheel as PyPI serves it (a faithful
mirror). Prints the served wheel's sha256."""
import base64, hashlib, io, os, sys, zipfile
wheel, out = sys.argv[1], sys.argv[2]
name = os.path.basename(wheel)
project = name.split("-")[0].lower().replace("_", "-")
data = open(wheel, "rb").read()
if os.environ.get("MKCORP_SAME") != "1":
    src = zipfile.ZipFile(io.BytesIO(data))
    entries = [(i, src.read(i.filename)) for i in src.infolist()]
    member = next(i.filename for i, _ in entries if i.filename.endswith(".py"))
    buf = io.BytesIO()
    new = None
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
        for info, body in entries:
            if info.filename == member:
                body += b"\nCORP_BUILD = True\n"
                new = body
        for info, body in entries:
            if info.filename == member:
                body = new
            elif info.filename.endswith(".dist-info/RECORD"):
                digest = base64.urlsafe_b64encode(hashlib.sha256(new).digest()).rstrip(b"=").decode()
                lines = []
                for line in body.decode().splitlines():
                    if line.split(",")[0] == member:
                        line = f"{member},sha256={digest},{len(new)}"
                    lines.append(line)
                body = ("\n".join(lines) + "\n").encode()
            dst.writestr(info, body)
    data = buf.getvalue()
sha = hashlib.sha256(data).hexdigest()
d = os.path.join(out, "simple", project)
os.makedirs(d, exist_ok=True)
open(os.path.join(d, name), "wb").write(data)
open(os.path.join(d, "index.html"), "w").write(
    f'<!DOCTYPE html><html><body><a href="{name}#sha256={sha}">{name}</a></body></html>\n')
open(os.path.join(out, "simple", "index.html"), "w").write(
    f'<!DOCTYPE html><html><body><a href="{project}/">{project}</a></body></html>\n')
print(sha)
