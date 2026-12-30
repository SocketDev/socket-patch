#!/usr/bin/env python3
"""Append a scratch test module to every production file of a crate: it calls each function
whose only parameters are text (`&str`, `&[u8]`, or two `&str`) with a corpus, under
catch_unwind. Usage: gen.py <crate src dir> [--drop <file of 'path:line' to drop>]"""
import os, re, sys, json

src = sys.argv[1]
drop = set()
if "--drop" in sys.argv:
    for l in open(sys.argv[sys.argv.index("--drop") + 1]):
        drop.add(l.strip())

SIG1 = re.compile(r'^(?P<ind>(?:    )?)(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?fn\s+(?P<name>\w+)\s*(?:<\s*\'\w+\s*>)?\(\s*(?:mut\s+)?_?\w+:\s*&(?:\'\w+\s+)?(?P<ty>str|\[u8\])\s*,?\s*\)(?P<rest>.*)$')
SIG2 = re.compile(r'^(?P<ind>(?:    )?)(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?fn\s+(?P<name>\w+)\s*(?:<\s*\'\w+\s*>)?\(\s*(?:mut\s+)?_?\w+:\s*&(?:\'\w+\s+)?str\s*,\s*(?:mut\s+)?_?\w+:\s*&(?:\'\w+\s+)?str\s*,?\s*\)(?P<rest>.*)$')
SIDE = re.compile(r'Command::new|remove_dir|remove_file|fs::write|fs::rename|set_var|remove_var|process::exit|std::process|create_dir|File::create|OpenOptions|set_permissions|symlink|hard_link|\.spawn\(|tokio::|reqwest|block_on')
IMPL = re.compile(r'^impl(?:<[^>]*>)?\s+(?:(?:[\w:]+(?:<[^>]*>)?)\s+for\s+)?(?P<ty>\w+)')

def is_test_path(p):
    b = os.path.basename(p)
    return ('test' in b) or ('/tests/' in p) or ('test_support' in p) or b in ('golden.rs',)

total = 0
files = 0
for d, _, fs in os.walk(src):
    for f in sorted(fs):
        if not f.endswith('.rs'): continue
        p = os.path.join(d, f)
        if is_test_path(p): continue
        text = open(p, encoding='utf-8').read()
        L = text.split('\n')
        if any(l.startswith('#![cfg(test)]') for l in L[:30]): continue
        # where the file's test code begins
        end = len(L)
        for i, l in enumerate(L):
            if l.startswith('#[cfg(test)]') or l.startswith('#[cfg(all(test'):
                end = i; break
        entries = []
        for i in range(end):
            l = L[i]
            two = False
            m = SIG1.match(l)
            if not m:
                m = SIG2.match(l); two = bool(m)
            if not m: continue
            if 'async' in l or 'unsafe' in l: continue
            # attributes above
            j = i - 1; cfg = False
            while j >= 0 and (L[j].strip().startswith('#[') or L[j].strip().startswith('///') or L[j].strip().startswith('//')):
                if 'cfg(' in L[j]: cfg = True
                j -= 1
            if cfg: continue
            ind = m.group('ind')
            name = m.group('name')
            # the body, to the closing brace at the same indent
            k = i
            while k < end and L[k] != ind + '}':
                k += 1
            body = '\n'.join(L[i:k + 1])
            if SIDE.search(body): continue
            if ind:
                # nearest column-0 item above
                j = i - 1
                while j >= 0 and (not L[j] or L[j][0] in ' \t}/#)' ):
                    j -= 1
                if j < 0: continue
                mi = IMPL.match(L[j])
                if not mi: continue
                call = f"{mi.group('ty')}::{name}"
            else:
                call = name
            tag = f"{p}:{i+1}"
            if tag in drop: continue
            if two:
                kind = 'P'
                clo = f"|a: &str, b: &str| {{ let _ = {call}(a, b); }}"
            elif m.group('ty') == 'str':
                kind = 'S'
                clo = f"|s: &str| {{ let _ = {call}(s); }}"
            else:
                kind = 'B'
                clo = f"|s: &[u8]| {{ let _ = {call}(s); }}"
            entries.append((kind, call, i + 1, clo))
        if not entries: continue
        files += 1; total += len(entries)
        out = ['', '#[cfg(test)]', '#[allow(warnings, clippy::all)]', 'mod zzfuzz_auto {', '    use super::*;', '    #[test]', '    fn zzfuzz() {',
               f'        let mut z = crate::zzfuzz_support::Run::new("{p}");']
        for kind, call, line, clo in entries:
            fn = {'S': 'text', 'P': 'pair', 'B': 'bytes'}[kind]
            out.append(f'        z.{fn}("{call}", {line}, &{clo}); // ZZ {p}:{line}')
        out += ['    }', '}', '']
        open(p, 'a', encoding='utf-8').write('\n'.join(out))
print(f"{files} files, {total} functions", file=sys.stderr)
