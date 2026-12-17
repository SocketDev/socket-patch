#!/usr/bin/env python3
"""schemarows.py <cli> <schema.json> <work-dir>

The selection filter's published JSON Schema beside the parser the CLI
runs: a corpus of filter files, each validated against the schema (Python
`jsonschema`, draft 2020-12) and handed to `scan --dry-run
--selection-filter` in an empty directory, where an invalid file is
`filter_invalid` (exit 2) before anything else happens.

Prints every file the two judge differently:
  schema-ok/cli-refuses   a file a caller validated and the scan refuses
  schema-refuses/cli-ok   a file the scan honors that the schema calls invalid
Strings ending in a newline are left out: Python's `$` also matches before
a final newline, which a JSON Schema pattern (ECMA 262) does not.
"""
import json, os, subprocess, sys

import jsonschema

CLI, SCHEMA, WORK = sys.argv[1:4]
schema = json.load(open(SCHEMA))
validator = jsonschema.Draft202012Validator(schema)
os.makedirs(os.path.join(WORK, "empty"), exist_ok=True)
os.makedirs(os.path.join(WORK, "home"), exist_ok=True)
ENV = {"PATH": os.environ["PATH"], "HOME": os.path.join(WORK, "home"), "SOCKET_NO_CONFIG": "1",
       "SOCKET_NO_UPDATE_CHECK": "1", "SOCKET_TELEMETRY_DISABLED": "1"}


def cli(text):
    path = os.path.join(WORK, "f.json")
    open(path, "w", encoding="utf-8").write(text)
    p = subprocess.run([CLI, "scan", "--dry-run", "--json", "--selection-filter", path,
                        "--cwd", os.path.join(WORK, "empty"), "--api-url", "http://127.0.0.1:1",
                        "--api-token", "t", "--org", "o"], env=ENV, capture_output=True, timeout=60)
    try:
        env = json.loads(p.stdout)
    except ValueError:
        return None, p.stderr.decode()[:200]
    err = env.get("error") or {}
    if err.get("code") == "filter_invalid":
        return False, err.get("message", "").split("f.json: ", 1)[-1][:160]
    return (p.returncode == 0), err.get("code")


def schema_ok(text):
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    return validator.is_valid(doc)


A, B = "GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"
paths = ["services/legacy/", "!apps/web/", "**/yarn.lock", "\\#literal/", "#x", " #x", "\t#x", "", " ", "   ",
         "a/../b", "..", "../x", "a/..", "a/..b", "..a/b", "C:/x", "c:x", "C:\\x", "a\u0000b", "/abs/", "a b/",
         " a", "a ", "\\!x", "!", "!!x", "!#x", "\\", "a\\", "a\\ ", "[", "a/[b", "**", "*", "/", "//", "é" * 512,
         "é" * 513, "a" * 1024, "a" * 1025, "~/x", "./x", "a//b", "a/./b", "x\n", "\nx", "a\rb", "a/**/b", "a?b",
         "{a,b}/", "\\ ", "a\\#", "foo/#bar", "\u00a0#x", "\u2028x", "!../x", "!a/../b", "a/...", ".../a", "a/. ./b"]
packages = ["lodash", "@scope/pkg", " Requests ", "group:artifact", "pkg:npm/lodash", "pkg:npm/lodash@4.17.20",
            "PKG:npm/%40scope/pkg@1.0.0?arch=x", "pkg:npm/@babel/core@7.0.0", "pkg:npm/@babel/core",
            "lodash@4.17.20", "@scope/pkg@1.0.0", "", " ", "  ", "pkg:", "pkg:npm", "pkg:npm/", "pkg:npm/@1.0.0",
            "pkg:npm/lodash@", "pkg:/lodash", "pkg:npm//lodash", "pkg:npm/lodash#sub", "pkg:npm/lodash?", "pkg: npm/x",
            " pkg:npm/lodash", "pkg:npm/lodash ", "pKg:NPM/Lodash", "pkgx:npm/lodash", "pkg", "pkg:n", "@", "@scope/",
            "@scope", "a b", "a/b/c", "github.com/foo/bar", "org.apache:commons@1", "é", "a" * 1024, "a" * 1025,
            "pkg:npm/" + "a" * 1016, "pkg:npm/" + "a" * 1017, "é" * 513, "lodash\t", "\tlodash", "a\u0000b",
            "pkg:npm/a\u0000b", "pkg:golang/github.com/foo/bar@v1.2.3", "pkg:maven/g/a@1.0", "pkg:pypi/Django@4.2",
            "pkg:npm/lodash@4.17.20@x", "pkg:npm/%40scope%2Fpkg", "PKG:", "pkg:@", "pkg:npm/@", "pkg:npm/@scope",
            "pkg:npm/@scope/", "pkg:npm/@scope/@1", "*", "lodash*", "pkg:npm/*", "pkg:*/lodash", "pkg://npm/lodash",
            "pkg:npm/lodash/", "pkg:npm/lodash@1.0.0?", "\u00a0lodash", "lodash\u00a0"]
advisories = [A, B, A.lower(), A.upper(), "ghsa-35JH-r3h4-6jhm", "cve-1999-1", "GHSA-35jh-r3h4", "GHSA-35jh-r3h4-6jhmx",
              "GHSA-35jh-r3h4-6jh_", "CVE-2021", "CVE-21-23337", "CVE-2021-", "CVE-2021-2333x", "pkg:npm/lodash", "lodash",
              "", " " + A, A + " ", "\t" + B, B + "\t", "GHSA-35jh-r3h4-6jhm-0000", "GHSA--r3h4-6jhm", "CVE-2021-0",
              "CVE-0000-0", "CVE-20211-1", "CVE-2021-" + "9" * 40, "CVE-2021-" + "9" * 2000, "CVE-２０２１-1", "CVE-2021-١",
              "GHSA-éééé-r3h4-6jhm", "GHSA-35jh-r3h4-6jhé", "PYSEC-2021-1", "OSV-2021-1", "RUSTSEC-2021-0001",
              "GO-2021-0001", "GHSA_35jh_r3h4_6jhm", "CVE_2021_1", "cVe-2021-1", "gHsA-35jh-r3h4-6jhm", "CVE-2021-1 ",
              "CVE-2021-1\u00a0", "\ufeffCVE-2021-1", "CVE–2021–1", "GHSA-35JH-R3H4-6JHM", "GHSA-0000-0000-0000",
              "GHSA-35j-r3h4-6jhm", "CVE-2021-1,CVE-2021-2", "CVE-2021-+1", "CVE-+202-1", "CVE-2021-1.0"]
states = ["reachable", "unreachable", "unknown", "Reachable", "REACHABLE", "", " reachable", "unreachable ", "none"]
others = [None, True, False, 0, 1, 1.5, [], {}, ["x"], {"x": 1}]

docs = []


def strings(value):
    """Every string in a JSON value, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from strings(v)


def add(doc):
    docs.append(json.dumps(doc, ensure_ascii=False))


def raw(text):
    docs.append(text)


add({"version": 1})
for v in [0, 2, -1, 1.5, "1", None, True, [1], {"v": 1}, 10**30]:
    add({"version": v})
for t in ['{"version": 1.0}', '{"version": 1e0}', '{"version": 10e-1}', '{"version": 1.00000000000000001}',
          '{"version": 01}', '{"version": +1}', '{"version": 1,}', '{"version": 1} ', ' {"version": 1}',
          '\ufeff{"version": 1}', '{"version": 1}\n', '{"version": 1}//x', '{"version": 1, "version": 1}',
          '{"version": 1, "skip": {}, "skip": {}}', '{"Version": 1}', '{"VERSION": 1}', '{}', '[]', 'null', '1', '"x"',
          '', ' ', '{"version": 1}{"version": 1}', '{"version": 1e400}', '{"version": -0}', '{"version": 1E0}',
          '{"version": 0x1}', "{'version': 1}", '{"version": 1, "skip": {"paths": ["a", "a"]}}',
          '{"version": 1, "reachability": [{"advisory": "%s", "state": "reachable", "state": "unreachable"}]}' % A,
          '{"version": 1, "skip": {"paths": [], "paths": []}}', '{"version":1,"unlistedAdvisories":"patch","unlistedAdvisories":"skip"}',
          '{"version": NaN}', '{"version": 1, "x": NaN}', '{"\\u0076ersion": 1}', '{"version": 1, "\\u0073kip": {}}']:
    raw(t)
for key in ["x", "$schema", "$id", "Skip", "reachable", "unlisted_advisories", "unlistedadvisories", "comment", "//", ""]:
    add({"version": 1, key: {}})
    add({"version": 1, "skip": {key: []}})
    add({"version": 1, "reachability": [{"advisory": A, "state": "reachable", key: 1}]})
for o in others:
    add({"version": 1, "skip": o})
    add({"version": 1, "reachability": o})
    add({"version": 1, "unlistedAdvisories": o})
    for k in ["paths", "packages", "advisories"]:
        add({"version": 1, "skip": {k: o}})
        add({"version": 1, "skip": {k: [o]}})
    add({"version": 1, "reachability": [o]})
    for k in ["advisory", "package", "state"]:
        f = {"advisory": A, "package": "pkg:npm/lodash", "state": "reachable"}
        f[k] = o
        add({"version": 1, "reachability": [f]})
        g = {"advisory": A, "state": "reachable"} if k != "advisory" else {"package": "lodash", "state": "reachable"}
        g[k] = o
        add({"version": 1, "reachability": [g]})
for u in ["patch", "skip", "Patch", "SKIP", "", " patch", "patch ", "unknown"]:
    add({"version": 1, "unlistedAdvisories": u})
for p in paths:
    add({"version": 1, "skip": {"paths": [p]}})
for p in packages:
    add({"version": 1, "skip": {"packages": [p]}})
    add({"version": 1, "reachability": [{"package": p, "state": "unreachable"}]})
    add({"version": 1, "reachability": [{"advisory": A, "package": p, "state": "unreachable"}]})
for a in advisories:
    add({"version": 1, "skip": {"advisories": [a]}})
    add({"version": 1, "reachability": [{"advisory": a, "state": "unreachable"}]})
for s in states:
    add({"version": 1, "reachability": [{"advisory": A, "state": s}]})
    add({"version": 1, "reachability": [{"package": "lodash", "state": s}]})
add({"version": 1, "reachability": [{"state": "reachable"}]})
add({"version": 1, "reachability": [{}]})
add({"version": 1, "reachability": [{"advisory": A}]})
add({"version": 1, "reachability": [{"package": "lodash"}]})
add({"version": 1, "reachability": []})
add({"version": 1, "skip": {}})
add({"version": 1, "skip": {"paths": [], "packages": [], "advisories": []}})
for n, key in [(1000, "paths"), (1001, "paths"), (1000, "packages"), (1001, "packages")]:
    add({"version": 1, "skip": {key: ["a%d" % i for i in range(n)]}})
for n in [100000, 100001]:
    add({"version": 1, "skip": {"advisories": ["CVE-2021-%d" % i for i in range(n)]}})
    add({"version": 1, "reachability": [{"advisory": "CVE-2021-%d" % i, "state": "unknown"} for i in range(n)]})
add({"version": 1, "skip": {"advisories": [A] * 3}})
add({"version": 1, "reachability": [{"advisory": A, "state": "reachable"}, {"advisory": A, "state": "unreachable"}]})

seen = set()
n = diff = 0
for text in docs:
    if text in seen:
        continue
    seen.add(text)
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    # Python's `$`: leave out a file holding a string that ends in a newline.
    if doc is not None and any(x.endswith("\n") for x in strings(doc)):
        continue
    s = schema_ok(text)
    c, why = cli(text)
    n += 1
    if s is None:
        # not JSON to Python: the CLI must refuse it too
        if c:
            diff += 1
            print("not-json/cli-ok          %s" % text[:150])
        continue
    if s and c is False:
        diff += 1
        print("schema-ok/cli-refuses    %-90s -> %s" % (text[:90], why))
    elif not s and c:
        diff += 1
        print("schema-refuses/cli-ok    %-90s" % text[:150])
    elif c is None:
        print("cli printed no envelope  %s -> %s" % (text[:90], why))
print("files: %d, judged differently: %d" % (n, diff))
