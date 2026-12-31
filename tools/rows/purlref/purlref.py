#!/usr/bin/env python3
"""purlref.py <zz_purl binary>: socket-patch's purl handling beside a purl library
(packageurl-python, `pip install packageurl-python`), over real package names of eight
ecosystems, each in the spellings the purl specification reads as the same package: the
library's canonical form, the unencoded form, an upper-case type or scheme, `pkg://`, extra
percent-encoding in either hex case, qualifiers, a subpath, a doubled slash, and the name's case
or separators where the library folds them. A spelling is kept only when the library itself
reads it back as the package.

For every kept spelling, against the purl socket-patch builds for the installed package:
  spec     `package_spec_matches(<spelling without its version>, installed)` must hold
  spec@v   the same with the version; and must not hold with another version
  key      `PurlKey` equality with the installed purl (qualifiers and subpath set aside)
  other    neither may match another package of the ecosystem
  vex      the library must read `canonical_base_purl(installed)` as the package

Prints the rows where the two disagree and a count per check."""
import subprocess, sys, urllib.parse, collections
from packageurl import PackageURL

BIN = sys.argv[1]
PKGS = {
 "npm": [("lodash", "4.17.21"), ("@babel/core", "7.24.0"), ("@types/node", "20.11.5"), ("socket.io-client", "4.7.4"),
         ("jquery.easing", "1.4.1"), ("left-pad", "1.3.0"), ("@angular/animations", "17.1.0"), ("core", "1.0.0"),
         ("@sindresorhus/is", "4.6.0"), ("ms", "2.1.3-beta.1"), ("semver", "7.6.0+build.5"), ("JSONStream", "1.3.5")],
 "pypi": [("Django", "4.2.9"), ("typing_extensions", "4.9.0"), ("ruamel.yaml", "0.18.5"), ("zope.interface", "6.1"),
          ("PyYAML", "6.0.1"), ("Flask-SQLAlchemy", "3.1.1"), ("backports.zoneinfo", "0.2.1"), ("requests", "2.31.0"),
          ("pytz", "2024.1"), ("torch", "2.2.0+cpu"), ("jaraco.classes", "3.3.0"), ("flask", "3.0.0rc1")],
 "golang": [("github.com/Azure/azure-sdk-for-go", "v68.0.0+incompatible"), ("golang.org/x/net", "v0.20.0"),
            ("gopkg.in/yaml.v3", "v3.0.1"), ("github.com/BurntSushi/toml", "v1.3.2"), ("k8s.io/client-go", "v0.29.1"),
            ("github.com/go-jose/go-jose/v4", "v4.0.1"), ("github.com/gin-gonic/gin", "v1.9.1"),
            ("github.com/golang/protobuf", "v1.5.3-0.20230101120000-abcdef123456")],
 "maven": [("org.apache.commons:commons-lang3", "3.14.0"), ("com.fasterxml.jackson.core:jackson-databind", "2.16.1"),
           ("org.springframework:spring-core", "6.1.3"), ("io.netty:netty-codec-http", "4.1.106.Final"),
           ("javax.inject:javax.inject", "1"), ("com.google.guava:guava", "33.0.0-jre")],
 "nuget": [("Newtonsoft.Json", "13.0.3"), ("Microsoft.Extensions.Logging", "8.0.0"), ("System.Text.Json", "8.0.1"),
           ("NUnit", "4.0.1"), ("Serilog", "3.1.1-dev-02078")],
 "composer": [("laravel/framework", "v10.42.0"), ("symfony/http-foundation", "v6.4.2"), ("guzzlehttp/guzzle", "7.8.1"),
              ("monolog/monolog", "3.5.0"), ("psr/log", "3.0.0")],
 "gem": [("rails", "7.1.3"), ("nokogiri", "1.16.0"), ("rack", "3.0.8"), ("RedCloth", "4.3.3"), ("activesupport", "7.1.3")],
 "cargo": [("serde_json", "1.0.111"), ("lazy_static", "1.4.0"), ("tokio", "1.35.1"), ("proc-macro2", "1.0.78"),
           ("Inflector", "0.11.4"), ("semver", "1.0.21+meta")],
}
QUALS = {"npm": "repository_url=https://registry.example.com", "pypi": "extension=tar.gz", "golang": "type=module",
         "maven": "type=jar", "nuget": "repository_url=https://nuget.example.com", "composer": "repository_url=https://repo.example.com",
         "gem": "platform=ruby", "cargo": "repository_url=https://crates.example.com"}

def ask(lines):
    p = subprocess.run([BIN], input="\n".join(lines) + "\n", capture_output=True, text=True)
    out = p.stdout.split("\n")[:-1]
    assert len(out) == len(lines), (len(out), len(lines), p.stderr[:300])
    return out

def ident(eco, name, version):
    if eco == "maven": ns, n = name.split(":")
    elif "/" in name: ns, n = name.rsplit("/", 1)
    else: ns, n = None, name
    return PackageURL(type=eco, namespace=ns, name=n, version=version)

def core(p): return (p.type, p.namespace, p.name, p.version)

def enc_all(s):  # percent-encode every character that is not a letter or a digit
    return "".join(c if c.isalnum() else "%%%02X" % ord(c) for c in s)

def spellings(eco, name, version, p):
    c = p.to_string(); v = set()
    v.add(("canonical", c))
    v.add(("unencoded", urllib.parse.unquote(c)))
    rest = c[len("pkg:" + eco):]
    v.add(("upper type", "pkg:" + eco.upper() + rest)); v.add(("title type", "pkg:" + eco.title() + rest))
    v.add(("upper scheme", "PKG:" + c[4:])); v.add(("pkg://", "pkg://" + c[4:])); v.add(("pkg:/", "pkg:/" + c[4:]))
    v.add(("lower hex", c.replace("%40", "%40").replace("%2B", "%2b").replace("%2F", "%2f")))
    v.add(("qualifier", c + "?" + QUALS[eco])); v.add(("subpath", c + "#src/lib")); v.add(("qualifier and subpath", c + "?" + QUALS[eco] + "#src/lib"))
    # the name and the version with every separator percent-encoded
    path, _, ver = c[4:].partition("@")
    segs = path.split("/")
    v.add(("encoded name", "pkg:" + "/".join(segs[:-1] + [enc_all(urllib.parse.unquote(segs[-1]))]) + ("@" + ver if ver else "")))
    if ver: v.add(("encoded version", "pkg:" + path + "@" + enc_all(urllib.parse.unquote(ver))))
    if len(segs) > 2: v.add(("doubled slash", "pkg:" + segs[0] + "/" + segs[1] + "//" + "/".join(segs[2:]) + ("@" + ver if ver else "")))
    v.add(("trailing slash on the type", "pkg:" + segs[0] + "//" + "/".join(segs[1:]) + ("@" + ver if ver else "")))
    # the name as its registry writes it, and in other cases and separators
    raw = name.replace(":", "/")
    for label, n in (("registry spelling", raw), ("upper name", raw.upper()), ("lower name", raw.lower()), ("title name", raw.title()),
                     ("underscores", raw.replace("-", "_")), ("hyphens", raw.replace("_", "-")), ("dots", raw.replace("-", ".").replace("_", "."))):
        v.add((label, f"pkg:{eco}/{n}@{version}")); v.add((label + ", encoded", f"pkg:{eco}/{urllib.parse.quote(n, safe='/')}@{urllib.parse.quote(version, safe='')}"))
    keep = []
    for label, s in sorted(v):
        try: q = PackageURL.from_string(s)
        except Exception: continue
        if core(q) == core(p): keep.append((label, s))
    return keep

def strip_version(s):
    head, sep, tail = s.partition("#"); head, qsep, q = head.partition("?")
    i = head.rfind("@")
    if i > head.find("/") + 1: head = head[:i]   # not the @ of an npm scope
    return head + (qsep + q if qsep else "") + (sep + tail if sep else "")

def other_version(s, version):
    for old in (version, urllib.parse.quote(version, safe=""), enc_all(version)):
        if s.count(old) and "@" + old in s: return s.replace("@" + old, "@" + ("9.9.9" if not old.startswith("v") else "v9.9.9"), 1)
    return None

builds = ask([f"build\t{eco}\t{name}\t{version}" for eco, ps in PKGS.items() for name, version in ps])
installed = {}; i = 0
for eco, ps in PKGS.items():
    for name, version in ps: installed[(eco, name)] = builds[i]; i += 1
none = [k for k, b in installed.items() if b == "NONE"]
print("built:", len(installed) - len(none), "of", len(installed), "| no purl for:", none)

lines, meta = [], []
for eco, ps in PKGS.items():
    for name, version in ps:
        inst = installed[(eco, name)]
        if inst == "NONE": continue
        p = ident(eco, name, version)
        for label, s in spellings(eco, name, version, p):
            bare = strip_version(s)
            lines.append(f"match\t{bare}\t{inst}"); meta.append(("spec", eco, name, label, bare, "true"))
            lines.append(f"match\t{s}\t{inst}"); meta.append(("spec@v", eco, name, label, s, "true"))
            o = other_version(s, version)
            if o: lines.append(f"match\t{o}\t{inst}"); meta.append(("spec@other", eco, name, label, o, "false"))
            lines.append(f"key\t{s}\t{inst}"); meta.append(("key", eco, name, label, s, "true"))
            for name2, version2 in ps:
                if name2 == name or installed[(eco, name2)] == "NONE": continue
                if core(ident(eco, name2, version2))[:3] == core(p)[:3]: continue
                lines.append(f"match\t{bare}\t{installed[(eco, name2)]}"); meta.append(("other", eco, name, label, bare + " vs " + installed[(eco, name2)], "false"))
        lines.append(f"canon\t{inst}"); meta.append(("vex", eco, name, "-", inst, p))
answers = ask(lines)
count = collections.Counter(); bad = collections.defaultdict(list)
for (check, eco, name, label, s, want), got in zip(meta, answers):
    count[check] += 1
    if check == "vex":
        try: ok = core(PackageURL.from_string(got)) == core(want)
        except Exception as e: ok = False
        if not ok: bad[check].append((eco, name, label, s, f"canonical_base_purl -> {got}; the library reads {core(PackageURL.from_string(got)) if got.startswith('pkg:') else '?'} for {core(want)}"))
    elif got != want: bad[check].append((eco, name, label, s, f"socket-patch says {got}"))
for check in ("spec", "spec@v", "spec@other", "key", "other", "vex"):
    print(f"\n== {check}: {count[check]} rows, {len(bad[check])} differ")
    seen = collections.Counter()
    for eco, name, label, s, why in bad[check]:
        seen[(eco, label)] += 1
        if seen[(eco, label)] <= 2: print(f"   {eco:8} {label:28} {s}   ({why})")
    for (eco, label), n in sorted(seen.items()):
        if n > 2: print(f"   … {eco} {label}: {n} rows in all")
