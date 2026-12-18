#!/usr/bin/env python3
"""stage_py.py <pm> <fixture-project> <dest>: a copy of a bench fixture whose index or
source URL carries userinfo, the way a project with a private index spells it."""
import json, re, shutil, sys, os
pm, src, dst = sys.argv[1:4]
URL = "https://ci-user:s3cr3tT0kenValue123@pypi.corp.example/simple"
shutil.copytree(src, dst, symlinks=True)
p = lambda f: os.path.join(dst, f)
rd = lambda f: open(p(f)).read()
def wr(f, s): open(p(f), "w").write(s)
if pm == "poetry":
    wr("pyproject.toml", rd("pyproject.toml").replace("[build-system]",
        '[[tool.poetry.source]]\nname = "corp"\nurl = "%s"\npriority = "primary"\n\n[build-system]' % URL))
    lock = rd("poetry.lock")
    # poetry writes [package.source] after files (and after [package.dependencies]) of each package
    blocks = lock.split("\n[[package]]\n")
    out = [blocks[0]]
    for b in blocks[1:]:
        if "\n[metadata]" in b:
            body, meta = b.split("\n[metadata]", 1)
            b = body.rstrip("\n") + '\n\n[package.source]\ntype = "legacy"\nurl = "%s"\nreference = "corp"\n\n[metadata]' % URL + meta
        else:
            b = b.rstrip("\n") + '\n\n[package.source]\ntype = "legacy"\nurl = "%s"\nreference = "corp"\n' % URL
        out.append(b)
    wr("poetry.lock", "\n[[package]]\n".join(out))
elif pm == "pip":
    for f in ("requirements.txt", "requirements.in"):
        s = rd(f)
        if f == "requirements.txt":
            # pip-compile emits the index line right after its header comment
            s = re.sub(r"(#\n)(?=[a-z])", r"\1--index-url %s\n\n" % URL, s, count=1)
        else:
            s = "--index-url %s\n" % URL + s
        wr(f, s)
elif pm == "pipenv":
    wr("Pipfile", rd("Pipfile").replace("https://pypi.org/simple", URL))
    wr("Pipfile.lock", rd("Pipfile.lock").replace("https://pypi.org/simple", URL))
elif pm == "uv":
    wr("pyproject.toml", rd("pyproject.toml") + '\n[[tool.uv.index]]\nname = "corp"\nurl = "%s"\ndefault = true\n' % URL)
    # uv writes the lock's registry and file URLs without the userinfo
    wr("uv.lock", rd("uv.lock").replace("https://pypi.org/simple", "https://pypi.corp.example/simple").replace("https://files.pythonhosted.org/", "https://pypi.corp.example/files/"))
elif pm == "pdm":
    wr("pyproject.toml", rd("pyproject.toml") + '\n[[tool.pdm.source]]\nname = "pypi"\nurl = "%s"\nverify_ssl = true\n' % URL)
elif pm == "hatch":
    wr("pyproject.toml", rd("pyproject.toml"))
elif pm == "pylock":
    # `pip lock` records each URL as it was fetched
    wr("pylock.toml", rd("pylock.toml").replace("https://pypi.org/simple", URL).replace("https://files.pythonhosted.org/", "https://ci-user:s3cr3tT0kenValue123@pypi.corp.example/files/"))
