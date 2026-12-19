#!/usr/bin/env python3
"""List the #[ignore]d tests of each integration suite, with module paths.

A lexical scan (not a parser): tracks inline `mod x {` nesting by brace depth
and follows `mod x;` into sibling files of a directory suite. Prints
`<suite>\t<full test name>` per ignored test, as libtest would name it.
usage: ignored_tests.py <crate>/tests
"""
import os, re, sys

TOKEN = re.compile(r'''
    (?P<lc>//[^\n]*) | (?P<bc>/\*.*?\*/) |
    (?P<raw>r(?P<h>\#*)".*?"(?P=h)) |
    (?P<str>"(?:\\.|[^"\\])*") |
    (?P<chr>'(?:\\.|[^'\\])') |
    (?P<attr>\#\[[^\]]*\]) |
    (?P<mod>\bmod\s+(?P<mname>[A-Za-z_0-9]+)\s*(?P<mend>[;{])) |
    (?P<fn>\bfn\s+(?P<fname>[A-Za-z_0-9]+)) |
    (?P<open>\{) | (?P<close>\})
''', re.S | re.X)

def scan(path, prefix, out, seen):
    if path in seen or not os.path.isfile(path):
        return
    seen.add(path)
    text = open(path, encoding='utf-8', errors='replace').read()
    depth = 0
    mods = []          # (name, depth at which it closes)
    pending = []       # attributes since the last item
    path_attr = None
    for m in TOKEN.finditer(text):
        k = m.lastgroup
        if m.group('lc') or m.group('bc') or m.group('raw') or m.group('str') or m.group('chr'):
            continue
        if m.group('attr'):
            a = m.group('attr')
            pending.append(a)
            pm = re.match(r'#\[path\s*=\s*"([^"]+)"\]', a)
            if pm:
                path_attr = pm.group(1)
            continue
        if m.group('mod'):
            name, end = m.group('mname'), m.group('mend')
            if end == '{':
                depth += 1
                mods.append((name, depth))
            else:
                here = os.path.dirname(path)
                base = os.path.basename(path)
                if path_attr:
                    cands = [os.path.join(here, path_attr)]
                else:
                    stem = os.path.splitext(base)[0]
                    sub = here if base in ('main.rs', 'mod.rs') else os.path.join(here, stem)
                    cands = [os.path.join(sub, name + '.rs'), os.path.join(sub, name, 'mod.rs')]
                for c in cands:
                    scan(os.path.normpath(c), prefix + [x for x, _ in mods] + [name], out, seen)
            pending, path_attr = [], None
            continue
        if m.group('fn'):
            is_test = any(re.match(r'#\[(tokio::)?test\b|#\[test_case|#\[rstest|#\[serial', a) or 'test' in a for a in pending)
            ign = any(a.startswith('#[ignore') for a in pending)
            if is_test and ign and depth == (mods[-1][1] if mods else 0):
                out.append('::'.join(prefix + [x for x, _ in mods] + [m.group('fname')]))
            pending, path_attr = [], None
            continue
        if m.group('open'):
            depth += 1
            pending, path_attr = [], None
        elif m.group('close'):
            if mods and mods[-1][1] == depth:
                mods.pop()
            depth -= 1
            pending, path_attr = [], None

root = sys.argv[1]
for entry in sorted(os.listdir(root)):
    p = os.path.join(root, entry)
    if entry.endswith('.rs') and os.path.isfile(p):
        suite, main = entry[:-3], p
    elif os.path.isfile(os.path.join(p, 'main.rs')):
        suite, main = entry, os.path.join(p, 'main.rs')
    else:
        continue
    out = []
    scan(main, [], out, set())
    for name in out:
        print(f'{suite}\t{name}')
