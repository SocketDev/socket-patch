#!/usr/bin/env python3
"""List `let Ok(..) = .. else { return <empty> }` sites in production code.

usage: letelse.py <repository>
Prints file:line, the enclosing fn, and the statement on one line.
Test files (tests/, *tests.rs, *_tests.rs, test_*) and #[cfg(test)] tails
are skipped.
"""
import re, sys, pathlib
root = pathlib.Path(sys.argv[1])
EMPTY = r'(?:Vec::new\(\)|None|Default::default\(\)|Ok\(Vec::new\(\)\)|Ok\(None\)|String::new\(\)|HashMap::new\(\)|BTreeMap::new\(\)|HashSet::new\(\)|BTreeSet::new\(\)|Ok\(Default::default\(\)\)|Ok\(\(\)\)|false|true|Ok\(false\)|Ok\(true\)|\w+::default\(\)|vec!\[\]|Ok\(vec!\[\]\)|)'
pat = re.compile(r'let (?:Ok|Some\(Ok)\(([^=]{0,80}?)\) =([^;]{0,400}?)else \{\s*return ' + EMPTY + r';?\s*\}', re.S)
fnpat = re.compile(r'^\s*(?:pub(?:\([^)]*\))? )?(?:async )?fn (\w+)', re.M)
for crate in ('socket-patch-core', 'socket-patch-cli'):
    for p in sorted((root / 'crates' / crate / 'src').rglob('*.rs')):
        rel = p.relative_to(root).as_posix()
        name = p.name
        if '/tests/' in rel or name.endswith('tests.rs') or name.startswith('test_') or 'test_support' in name:
            continue
        text = p.read_text(errors='replace')
        cut = text.find('#[cfg(test)]\nmod tests')
        body = text if cut < 0 else text[:cut]
        for m in pat.finditer(body):
            line = body.count('\n', 0, m.start()) + 1
            fns = [f for f in fnpat.finditer(body, 0, m.start())]
            fn = fns[-1].group(1) if fns else '?'
            stmt = ' '.join(m.group(0).split())
            print(f'{rel}:{line}\t{fn}\t{stmt[:230]}')
