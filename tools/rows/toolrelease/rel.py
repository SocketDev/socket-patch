#!/usr/bin/env python3
"""Releases of the package managers since a time. rel.py <ISO time>"""
import json, sys, urllib.request, concurrent.futures as cf
since = sys.argv[1]
NPM = ["pnpm","bun","vlt","@yarnpkg/cli-dist","npm","yarn","corepack","turbo","nx","lerna","@microsoft/rush","patch-package","node-gyp"]
PYPI = ["uv","poetry","pdm","pipenv","hatch","pip","pip-tools","virtualenv","pipx","tox","nox","pip-audit","setuptools","wheel","installer","build","cyclonedx-bom","poetry-core","pdm-backend","hatchling"]
GEMS = ["bundler","rubygems-update","bootsnap","bundler-audit"]
CRATES = []
def get(url):
    req = urllib.request.Request(url, headers={"User-Agent":"release-check", "Accept":"application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)
def npm(p):
    try:
        d = get("https://registry.npmjs.org/" + p.replace("/", "%2f"))
        return [(t, p, v) for v, t in d["time"].items() if v not in ("created","modified") and t > since]
    except Exception as e:
        return [("ERR", p, str(e)[:80])]
def pypi(p):
    try:
        d = get(f"https://pypi.org/pypi/{p}/json")
        out = []
        for v, files in d["releases"].items():
            ts = [f["upload_time_iso_8601"] for f in files]
            if ts and min(ts) > since:
                out.append((min(ts), p, v))
        return out
    except Exception as e:
        return [("ERR", p, str(e)[:80])]
def gem(p):
    try:
        d = get(f"https://rubygems.org/api/v1/versions/{p}.json")
        return [(x["created_at"], p, x["number"]) for x in d if x["created_at"] > since]
    except Exception as e:
        return [("ERR", p, str(e)[:80])]
with cf.ThreadPoolExecutor(8) as ex:
    rows = []
    for fn, names in ((npm, NPM), (pypi, PYPI), (gem, GEMS)):
        for r in ex.map(fn, names):
            rows += r
for r in sorted(rows):
    print(*r)
print(len(rows), "rows since", since)
