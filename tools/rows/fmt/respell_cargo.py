#!/usr/bin/env python3
"""respell_cargo.py <Cargo.toml> <reorder|features|subtable|spaces>

The dependency line a hosted Cargo scan rewrote
(`name = { version = "…", registry = "socket-patch-<uuid>" }`) in other
spellings Cargo reads the same way: keys reordered, a `default-features`
key added (what `cargo add --no-default-features` leaves), a
`[dependencies.<name>]` sub-table, inner spaces dropped. In place.
"""
import re, sys
p, how = sys.argv[1], sys.argv[2]
t = open(p).read()
m = re.search(r'^(?P<n>[A-Za-z0-9_-]+) = \{ version = (?P<v>"[^"]*"), registry = (?P<r>"socket-patch-[^"]*") \}\n', t, re.M)
if m:
    n, v, r = m.group("n"), m.group("v"), m.group("r")
    if how == "reorder": new = f'{n} = {{ registry = {r}, version = {v} }}\n'
    elif how == "features": new = f'{n} = {{ version = {v}, registry = {r}, default-features = false }}\n'
    elif how == "spaces": new = f'{n} = {{version = {v}, registry = {r}}}\n'
    elif how == "subtable":
        t = t[:m.start()] + t[m.end():]
        t = t.rstrip("\n") + f'\n\n[dependencies.{n}]\nversion = {v}\nregistry = {r}\n'; new = None
    if new is not None: t = t[:m.start()] + new + t[m.end():]
open(p, "w").write(t)
