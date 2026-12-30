#!/usr/bin/env python3
"""Build the corpus: hand strings with a multibyte character at each small offset, the raw
string literals of the repository's Rust sources (inline lock fixtures) and its fixture
files, each as written and with one character replaced by a 2-, 3- or 4-byte one."""
import os, re, sys, json, random
repo, out = sys.argv[1], sys.argv[2]
rnd = random.Random(20261230)
MB = ["é", "日", "😀", "İ", "\u0301", "ß", "\u00a0", "\ufeff"]
hand = ["", "é", "日本語", "😀", "İ", "ß", "a\u0301", "\ufeff", "\ufeffx", "é@1.0.0", "@é/x", "@scope/é", "é/é", "é:é", "é=é",
        "名前@npm:1.0.0", "pkg:npm/é@1.0.0", "pkg:pypi/é@1.0.0", "pkg:maven/é/é@1.0", "é.é.é", "1.é.0", "v1.0.0-é", "é-1.0.0.tgz",
        "https://é.example/é", "file:é", "é\\é", "C:\\é\\x", "/é/x", "./é", "../é", "é ", " é", "é\n", "é\r\n", "\"é\"", "'é'",
        "# é", "// é", "/* é */", "<!-- é -->", "<é>é</é>", "{\"é\":\"é\"}", "[é]", "é: é", "- é", "é = \"é\"", "[[é]]", "é==1.0", "é>=1,<2",
        "sha512-é", "sha1-é=", "é" * 64, "é" * 40, "é" * 8, "0123456789abcdef" * 4, "é" + "0123456789abcdef" * 4]
for n in range(0, 72):
    for c in ("é", "日", "😀"):
        hand.append("a" * n + c + "a" * 70)
        hand.append("a" * 70 + c + "a" * n)
        hand.append("0" * n + c)
        hand.append(c + "0" * n)
for sep in "@:/=#-_. \t\"'<>[]{}(),;!~^*?&%$+|\\":
    for c in ("é", "😀"):
        hand += [c + sep, sep + c, c + sep + c, "a" + sep + c + sep + "a", sep + sep + c, c + sep + sep]

docs = []
RAW = re.compile(r'r(#+)"(.*?)"\1', re.S)
NAMES = re.compile(r'(\.lock|\.json|\.jsonc|\.ya?ml|\.toml|\.xml|\.txt|\.gradle|\.kts|\.sbt|\.mod|\.sum|\.gemspec|\.cfg|\.ini|\.props|\.targets|\.csproj|\.config|\.lockfile|\.bzl|\.bazel|\.rb|\.pom|\.sha\d+|\.properties|\.npmrc|\.yarnrc|rc)$|^(Gemfile|Pipfile|go\.work|\.npmrc)')
for d, dn, fs in os.walk(repo):
    dn[:] = [x for x in dn if x not in ("target", ".git", "node_modules")]
    for f in fs:
        p = os.path.join(d, f)
        try:
            if f.endswith(".rs"):
                t = open(p, encoding="utf-8").read()
                for m in RAW.finditer(t):
                    s = m.group(2)
                    if 12 <= len(s) <= 6000: docs.append(s)
            elif NAMES.search(f) and os.path.getsize(p) <= 12000:
                docs.append(open(p, encoding="utf-8").read())
        except (UnicodeDecodeError, OSError):
            pass
docs = sorted(set(docs))
rnd.shuffle(docs)
print(f"{len(docs)} documents", file=sys.stderr)
DOCS = docs[: int(sys.argv[3]) if len(sys.argv) > 3 else 1500]

def mutate(s, k):
    res = []
    if not s: return res
    cs = list(s)
    idx = [i for i, c in enumerate(cs) if c not in "\n\r"]
    if not idx: return res
    # structural neighbours first, then anywhere
    near = [i for i in idx if (i > 0 and cs[i - 1] in "@:/=#-\" '<>[{(,") or (i + 1 < len(cs) and cs[i + 1] in "@:/=#-\" '<>]}),")]
    for j in range(k):
        pool = near if (j % 2 == 0 and near) else idx
        i = rnd.choice(pool)
        c = MB[j % 3] if j < 6 else rnd.choice(MB)
        t = cs[:]
        if j % 3 == 2: t.insert(i, c)
        else: t[i] = c
        res.append("".join(t))
    return res

corpus = list(hand)
lines = set()
for dtext in DOCS:
    corpus.append(dtext)
    corpus += mutate(dtext, 5)
    for l in dtext.split("\n"):
        l = l.rstrip("\r")
        if 3 <= len(l) <= 300: lines.add(l)
lines = sorted(lines)
rnd.shuffle(lines)
for l in lines[:6000]:
    corpus.append(l)
    corpus += mutate(l, 3)
    corpus.append(l.strip())
corpus = sorted(set(corpus))
json.dump(corpus, open(out, "w", encoding="utf-8"), ensure_ascii=False)
print(f"{len(corpus)} strings, {sum(len(c.encode()) for c in corpus)} bytes", file=sys.stderr)
