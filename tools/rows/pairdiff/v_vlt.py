"""vlt variants for pairdiff.py: the shapes of vlt-lock.json a hosted scan reads and rewrites."""
import os, re, json, shutil, subprocess
class Skip(Exception): pass
STEPS = [['scan', '--json'], ['scan', '--json'], ['vex', '-O', '-', '--product', 'pkg:generic/project'], ['rollback', '--json'], ['scan', '--json', '--dry-run']]
BOM = '\ufeff'
def context(fixture, env, binary, work):
    probe = os.path.join(work, '_probe', 'project')
    if os.path.exists(os.path.dirname(probe)): shutil.rmtree(os.path.dirname(probe))
    os.makedirs(os.path.dirname(probe)); shutil.copytree(fixture, probe, symlinks=True)
    p = subprocess.run([binary, 'scan', '--json', '--cwd', probe], env=env, capture_output=True, timeout=300)
    mods = [re.match(r'pkg:npm/(.+)@([^@]+)$', e['purl']).groups() for e in json.loads(p.stdout)['events'] if e.get('action') == 'applied']
    assert len(mods) >= 2, mods
    return mods
L = 'vlt-lock.json'
def rd(p):
    with open(p, newline='') as f: return f.read()
def wr(p, text):
    with open(p, 'w', newline='') as f: f.write(text)
def ed(proj, fn, rel=L):
    p = os.path.join(proj, rel); old = rd(p); new = fn(old)
    assert new != old, 'variant changed nothing'
    wr(p, new)
def key(mod): return '~npm~%s@%s' % (mod[0].replace('/', '+'), mod[1])
def node_line(t, mod):
    m = re.search(r'^ *"%s": \[.*\],?$' % re.escape(key(mod)), t, re.M)
    assert m, key(mod)
    return m.group(0)
V = {}
def variant(f): V[f.__name__] = f; return f
@variant
def control(p, m): pass
@variant
def fmt_pretty(p, m): ed(p, lambda t: json.dumps(json.loads(t), indent=2) + '\n')
@variant
def fmt_minified(p, m): ed(p, lambda t: json.dumps(json.loads(t), separators=(',', ':')))
@variant
def fmt_tabs(p, m): ed(p, lambda t: t.replace('    "', '\t\t"').replace('  "', '\t"'))
@variant
def fmt_spaces_in_arrays(p, m): ed(p, lambda t: re.sub(r'\[0,"', '[ 0, "', t).replace('","', '", "'))
@variant
def crlf(p, m): ed(p, lambda t: t.replace('\n', '\r\n'))
@variant
def bom(p, m): ed(p, lambda t: BOM + t)
@variant
def no_final_newline(p, m): ed(p, lambda t: t.rstrip('\n') if t.endswith('\n') else t + '\n')
@variant
def mixed_eol(p, m):
    def f(t):
        lines = t.split('\n'); k = len(lines) // 2
        return '\r\n'.join(lines[:k]) + '\r\n' + '\n'.join(lines[k:])
    ed(p, f)
@variant
def dup_key_last_is_upstream(p, m):
    def f(t):
        l = node_line(t, m[0]); other = l.replace('sha512-', 'sha512-AAAA', 1)
        return t.replace(l, other + ('' if other.endswith(',') else ',') + '\n' + l)
    ed(p, f)
@variant
def dup_key_first_is_upstream(p, m):
    def f(t):
        l = node_line(t, m[0]); other = l.replace('sha512-', 'sha512-AAAA', 1)
        return t.replace(l, (l if l.endswith(',') else l + ',') + '\n' + other)
    ed(p, f)
@variant
def dup_key_identical(p, m):
    def f(t):
        l = node_line(t, m[0]); return t.replace(l, (l if l.endswith(',') else l + ',') + '\n' + l)
    ed(p, f)
@variant
def key_with_escape(p, m):
    def f(t):
        l = node_line(t, m[0]); return t.replace(l, l.replace('"' + key(m[0]) + '"', '"' + key(m[0]).replace('@', '\\u0040') + '"'))
    ed(p, f)
@variant
def node_without_tarball(p, m):
    def f(t):
        l = node_line(t, m[0]); return t.replace(l, re.sub(r',"https://[^"]+"\]', ']', l))
    ed(p, f)
@variant
def node_null_integrity(p, m):
    def f(t):
        l = node_line(t, m[0]); return t.replace(l, re.sub(r'"sha512-[^"]+"', 'null', l))
    ed(p, f)
@variant
def node_with_manifest(p, m):
    def f(t):
        l = node_line(t, m[0]); return t.replace(l, l.replace('"]', '",null,{"name":"%s","version":"%s","dependencies":{"x":"1"}}]' % m[0]))
    ed(p, f)
@variant
def node_flags_and_name_null(p, m):
    def f(t):
        l = node_line(t, m[0]); l2 = re.sub(r'\[0,"[^"]+"', '[3,null', l)
        return t.replace(l, l2)
    ed(p, f)
@variant
def second_node_same_release_extra(p, m):
    def f(t):
        l = node_line(t, m[0]); other = l.replace('"' + key(m[0]) + '"', '"' + key(m[0]) + '~peerx"')
        return t.replace(l, (l if l.endswith(',') else l + ',') + '\n' + other)
    ed(p, f)
@variant
def second_node_custom_registry(p, m):
    def f(t):
        l = node_line(t, m[0]); other = l.replace('"~npm~', '"~corp~').replace('https://registry.npmjs.org/', 'https://npm.example.test/')
        t = t.replace(l, (l if l.endswith(',') else l + ',') + '\n' + other)
        return t.replace('"npm": "https://registry.npmjs.org/"', '"npm": "https://registry.npmjs.org/",\n      "corp": "https://npm.example.test/"')
    ed(p, f)
@variant
def other_version_of_patched(p, m):
    def f(t):
        l = node_line(t, m[0]); other = l.replace(m[0][1], '0.0.1')
        return t.replace(l, other + ('' if other.endswith(',') else ',') + '\n' + l)
    ed(p, f)
@variant
def registry_is_a_mirror(p, m):
    ed(p, lambda t: t.replace('https://registry.npmjs.org/', 'https://npm.example.test/'))
@variant
def options_absent(p, m):
    ed(p, lambda t: re.sub(r'  "options": \{.*?\n  \},\n', '', t, flags=re.S))
@variant
def patched_node_first_and_last(p, m):
    def f(t):
        d = json.loads(t); nodes = d['nodes']; a, b = key(m[0]), key(m[1])
        d['nodes'] = {a: nodes[a], **{k: v for k, v in nodes.items() if k not in (a, b)}, b: nodes[b]}
        out = json.dumps(d, indent=2)
        return re.sub(r'\[\s+(\d+),\s+("[^"]*"),\s+("[^"]*"),\s+("[^"]*")\s+\]', r'[\1,\2,\3,\4]', out) + '\n'
    ed(p, f)
@variant
def trailing_garbage_after_document(p, m): ed(p, lambda t: t + '{}\n')
@variant
def lock_in_hidden_dir_too(p, m):
    os.makedirs(os.path.join(p, 'node_modules'), exist_ok=True)
    shutil.copy(os.path.join(p, L), os.path.join(p, 'node_modules', '.vlt-lock.json'))
VARIANTS = V
