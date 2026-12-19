#!/usr/bin/env python3
"""variants.py <pinned Gemfile> <gem> <outdir>

The hosted line of <gem> (`gem "x", "req", source: "<patch registry>"`) in
the spellings a formatter or a person leaves it in. One Gemfile per
spelling; Bundler reads the same declaration from each.
"""
import re, sys, os
src, gem, out = sys.argv[1:4]
text = open(src).read()
m = re.search(r'^gem "%s", (?P<req>"[^"]*"), source: (?P<url>"[^"]*")\n' % re.escape(gem), text, re.M)
assert m, "no pinned line"
req, url = m.group("req"), m.group("url")
sq = lambda s: "'" + s[1:-1] + "'"
V = {
    "asis": f'gem "{gem}", {req}, source: {url}\n',
    "wrap-before-source": f'gem "{gem}", {req},\n    source: {url}\n',
    "wrap-after-name": f'gem "{gem}",\n    {req}, source: {url}\n',
    "wrap-each-arg": f'gem "{gem}",\n    {req},\n    source: {url}\n',
    "wrap-after-key": f'gem "{gem}", {req}, source:\n    {url}\n',
    "parens-multiline": f'gem(\n  "{gem}",\n  {req},\n  source: {url}\n)\n',
    "parens-oneline": f'gem("{gem}", {req}, source: {url})\n',
    "single-quotes": f"gem '{gem}', {sq(req)}, source: {sq(url)}\n",
    "single-quotes-wrapped": f"gem '{gem}', {sq(req)},\n    source: {sq(url)}\n",
    "rocket": f'gem "{gem}", {req}, :source => {url}\n',
    "trailing-comment": f'gem "{gem}", {req}, source: {url} # pinned\n',
    "comment-wrapped": f'gem "{gem}", {req}, # pinned\n    source: {url}\n',
    "require-after": f'gem "{gem}", {req}, source: {url}, require: false\n',
    "require-wrapped-after": f'gem "{gem}", {req}, source: {url},\n                    require: false\n',
    "require-before": f'gem "{gem}", {req}, require: false, source: {url}\n',
    "backslash": f'gem "{gem}", {req}, \\\n    source: {url}\n',
    "in-group": f'group :default do\n  gem "{gem}", {req}, source: {url}\nend\n',
    "source-block": f'source {url} do\n  gem "{gem}", {req}\nend\n',
    "if-modifier": f'gem "{gem}", {req}, source: {url} if true\n',
    "tabs": f'gem\t"{gem}",\t{req},\tsource:\t{url}\n',
    "no-trailing-slash-space": f'gem "{gem}",{req},source: {url}\n',
    "crlf": None,
}
os.makedirs(out, exist_ok=True)
for name, line in V.items():
    if name == "crlf":
        body = text.replace("\n", "\r\n")
    else:
        body = text[:m.start()] + line + text[m.end():]
    open(os.path.join(out, name + ".Gemfile"), "w", newline="").write(body)
print(len(V), "variants")
