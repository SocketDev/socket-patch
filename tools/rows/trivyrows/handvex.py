#!/usr/bin/env python3
"""handvex.py <a socket.vex.json this CLI wrote> <out> <product purl> <advisory name> [alias ...]
A copy of a real document with its one statement moved to another package and advisory: the
package product and the first product's subcomponent become <product purl>. For asking a scanner
how it matches a spelling, where no stand-in serves that ecosystem. Not a socket-patch run."""
import json, sys
src, out, purl, name = sys.argv[1:5]; aliases = sys.argv[5:]
d = json.load(open(src)); s = d["statements"][0]
s["vulnerability"] = {"name": name, **({"aliases": aliases} if aliases else {})}
s["products"][0]["subcomponents"] = [{"@id": purl}]
s["products"] = [s["products"][0], {"@id": purl}]
d["statements"] = [s]
json.dump(d, open(out, "w"), indent=2)
