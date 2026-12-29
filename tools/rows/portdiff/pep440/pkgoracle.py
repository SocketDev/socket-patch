#!/usr/bin/env python3
"""The same pairs through packaging's SpecifierSet (prereleases allowed)."""
import os, sys, packaging
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version
root = sys.argv[1]
with open(os.path.join(root, "packaging.tsv"), "w") as f:
    for line in open(os.path.join(root, "pairs.tsv")):
        c, v = line.rstrip("\n").split("\t")
        try:
            r = "yes" if SpecifierSet(c).contains(Version(v), prereleases=True) else "no"
        except InvalidSpecifier as e:
            r = "invalid"
        f.write(f"{c}\t{v}\t{r}\n")
print("packaging", packaging.__version__)
