#!/usr/bin/env python3
"""fold_uv.py <pyproject.toml> [fold|indent|subtable]

Hand-made stand-ins for a TOML formatter over the lines a uv scan wrote
(the sandbox refuses to fetch a formatter; these follow pyproject-fmt's
README and #2905):
  fold      `[tool.uv.sources]` folded into `[tool.uv]` as dotted keys,
            arrays indented by two spaces (pyproject-fmt's defaults)
  indent    arrays indented by two spaces only (taplo's default)
  subtable  each source as its own `[tool.uv.sources.<name>]` table
uv reads the same settings from each; the file is rewritten in place.
"""
import re, sys
p, how = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "fold")
t = open(p).read()
t = re.sub(r"^    (?=[#\"'])", "  ", t, flags=re.M)
m = re.search(r"\n\[tool\.uv\.sources\]\n((?:[^\[\n][^\n]*\n)+)", t)
if m and how in ("fold", "subtable"):
    rows = m.group(1).splitlines()
    t = t[:m.start()] + t[m.end():]
    if how == "fold":
        add = "".join("sources." + r + "\n" for r in rows)
        if re.search(r"^\[tool\.uv\]\n", t, flags=re.M):
            # after the last line of the [tool.uv] table
            mm = re.search(r"^\[tool\.uv\]\n(?:(?!\[).*\n)*", t, flags=re.M)
            body = mm.group(0).rstrip("\n") + "\n"
            t = t[:mm.start()] + body + add + t[mm.end():]
        else:
            t = t.rstrip("\n") + "\n\n[tool.uv]\n" + add
    else:
        for r in rows:
            name, val = r.split(" = ", 1)
            inner = val.strip()[1:-1].strip()
            t = t.rstrip("\n") + f"\n\n[tool.uv.sources.{name}]\n" + "\n".join(x.strip() for x in inner.split(", ")) + "\n"
open(p, "w").write(t)
