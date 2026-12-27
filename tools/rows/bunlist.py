#!/usr/bin/env python3
"""bunlist.py <bun binary> <repo>/crates/socket-patch-core/src/vendor/bun_default_trusted.txt
Bun's default trusted list as the installed release holds it, against the
copy the hosted and vendored rewrites skip by (#371). The list is embedded
in the binary as newline-separated names: find the copy's first two lines,
read names until a line that is not one, and print both set differences.
On 585a105 with Bun 1.4.5: 367 names on each side, no difference (entry
12-27 05Z). A release that adds a name is a default-trusted package the
rewrite would take off the registry, so run this after a Bun upgrade."""
import re, sys
data = open(sys.argv[1], "rb").read()
ours = [l.strip() for l in open(sys.argv[2]) if l.strip()]
start = data.find((ours[0] + "\n" + ours[1] + "\n").encode())
if start < 0:
    sys.exit("the copy's first two names are not adjacent in the binary: find the list by another pair")
valid = re.compile(rb"^[@a-zA-Z0-9][@a-zA-Z0-9._/-]*$")
names, pos = [], start
while True:
    nl = data.find(b"\n", pos)
    line = data[pos:nl] if 0 <= nl - pos <= 100 else b""
    if not valid.match(line):
        tail = data[pos:data.find(b"\x00", pos)]
        if 0 < len(tail) < 100 and valid.match(tail):
            names.append(tail.decode())
        break
    names.append(line.decode()); pos = nl + 1
print(len(names), "names in the binary;", len(ours), "in the copy")
print("in the binary, not the copy:", sorted(set(names) - set(ours)))
print("in the copy, not the binary:", sorted(set(ours) - set(names)))
