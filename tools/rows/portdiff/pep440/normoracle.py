import sys
from packaging.version import Version, InvalidVersion
def parse(s):
    try:
        return Version(s)
    except InvalidVersion:
        return None
with open(sys.argv[2], "w", encoding="utf-8") as out:
    for line in open(sys.argv[1], encoding="utf-8", newline="\n"):
        line = line.rstrip("\n")
        kind, v = line.split("\t", 1)
        if kind == "norm":
            p = parse(v)
            got = str(p) if p is not None else "INVALID"
        else:
            a, b = parse(kind[3:]), parse(v)
            got = "true" if (a is not None and b is not None and a == b) else "false"
        out.write(f"{line}\t{got}\n")
