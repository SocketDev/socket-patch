"""Agent-mode variants for pairdiff.py over the pnpm and vlt bench fixtures: staged offline records
(stage.py) for three packages, and the shapes of the store their copies live in."""
import os, re, json, shutil, subprocess, sys
class Skip(Exception): pass
STEPS = [['apply', '--offline', '--json'], ['apply', '--offline', '--json'], ['list', '--json'],
         ['vex', '--offline', '-O', '-', '--product', 'pkg:generic/project'], ['rollback', '--offline', '--json'],
         ['apply', '--offline', '--dry-run', '--json'], ['scan', '--mode', 'agent', '--offline', '--json']]
HERE = os.path.dirname(os.path.abspath(__file__))
def store(p):
    for s, fmt in (('node_modules/.pnpm', '%s@%s'), ('node_modules/.vlt', '~npm~%s@%s')):
        if os.path.isdir(os.path.join(p, s)): return os.path.join(p, s), fmt
    raise Skip('no store')
def pkgs(p):
    root, fmt = store(p); out = []
    for d in sorted(os.listdir(root)):
        m = re.match(r'^(?:~npm~)?([a-z][a-z0-9]*)@(\d[\d.]*)$', d)
        if m and os.path.isfile(os.path.join(root, d, 'node_modules', m.group(1), 'index.js')): out.append(m.groups())
        if len(out) == 3: break
    assert len(out) == 3
    return out
def copy_dir(p, mod, extra=''):
    root, fmt = store(p); return os.path.join(root, fmt % mod + extra, 'node_modules', mod[0])
def stage(p, mods):
    specs = ['a000000%d-2222-4222-8222-00000000000%d=pkg:npm/%s@%s=package/index.js=%s=\\n/* row patch */\\n' % (i, i, m[0], m[1], os.path.join(copy_dir(p, m), 'index.js')) for i, m in enumerate(mods)]
    subprocess.run([sys.executable, os.path.join(HERE, 'stage.py'), p] + specs, check=True, capture_output=True)
def blob_of(p, mod, which):
    man = json.load(open(os.path.join(p, '.socket/manifest.json')))
    rec = man['patches']['pkg:npm/%s@%s' % mod]['files']['package/index.js']
    return os.path.join(p, '.socket/blobs', rec[which])
def peer_dir(p, mod, n=1):
    root, fmt = store(p)
    extra = ('_peerx@%d.0.0' % n) if root.endswith('.pnpm') else ('~peerx%d' % n)
    dst = os.path.join(root, fmt % mod + extra)
    shutil.copytree(os.path.join(root, fmt % mod), dst, symlinks=True)
    return os.path.join(dst, 'node_modules', mod[0])
V = {}
def variant(f): V[f.__name__] = f; return f
@variant
def control(p, ctx): stage(p, pkgs(p))
@variant
def peer_copy(p, ctx):
    m = pkgs(p); peer_dir(p, m[0]); stage(p, m)
@variant
def two_peer_copies_one_patched(p, ctx):
    m = pkgs(p); d1 = peer_dir(p, m[0], 1); d2 = peer_dir(p, m[0], 2); stage(p, m)
    shutil.copy(blob_of(p, m[0], 'afterHash'), os.path.join(d2, 'index.js'))
@variant
def peer_copy_drifted(p, ctx):
    m = pkgs(p); d1 = peer_dir(p, m[0]); stage(p, m)
    open(os.path.join(d1, 'index.js'), 'a').write('\n// local edit\n')
@variant
def primary_drifted_peer_clean(p, ctx):
    m = pkgs(p); d1 = peer_dir(p, m[0]); stage(p, m)
    open(os.path.join(copy_dir(p, m[0]), 'index.js'), 'a').write('\n// local edit\n')
@variant
def peer_copy_no_before_blob(p, ctx):
    m = pkgs(p); peer_dir(p, m[0]); stage(p, m); os.remove(blob_of(p, m[0], 'beforeHash'))
@variant
def no_before_blobs(p, ctx):
    m = pkgs(p); stage(p, m)
    for mod in m: os.remove(blob_of(p, mod, 'beforeHash'))
@variant
def no_after_blob(p, ctx):
    m = pkgs(p); peer_dir(p, m[1]); stage(p, m); os.remove(blob_of(p, m[1], 'afterHash'))
@variant
def peer_copy_missing_file(p, ctx):
    m = pkgs(p); d1 = peer_dir(p, m[0]); stage(p, m); os.remove(os.path.join(d1, 'index.js'))
@variant
def peer_copy_is_a_link_to_primary(p, ctx):
    m = pkgs(p); root, fmt = store(p)
    extra = '_peerx@1.0.0' if root.endswith('.pnpm') else '~peerx1'
    os.makedirs(os.path.join(root, fmt % m[0] + extra, 'node_modules'))
    os.symlink(copy_dir(p, m[0]), os.path.join(root, fmt % m[0] + extra, 'node_modules', m[0][0])); stage(p, m)
@variant
def primary_missing_peer_present(p, ctx):
    m = pkgs(p); d1 = peer_dir(p, m[0]); stage(p, m)
    shutil.rmtree(os.path.dirname(os.path.dirname(copy_dir(p, m[0]))))
@variant
def record_for_an_absent_release(p, ctx):
    m = pkgs(p); stage(p, m)
    man = json.load(open(os.path.join(p, '.socket/manifest.json')))
    rec = dict(man['patches']['pkg:npm/%s@%s' % m[0]], uuid='a0000009-2222-4222-8222-000000000009', purl='pkg:npm/%s@0.0.1' % m[0][0])
    man['patches']['pkg:npm/%s@0.0.1' % m[0][0]] = rec; json.dump(man, open(os.path.join(p, '.socket/manifest.json'), 'w'))
@variant
def qualified_record(p, ctx):
    m = pkgs(p); peer_dir(p, m[0]); stage(p, m)
    man = json.load(open(os.path.join(p, '.socket/manifest.json'))); k = 'pkg:npm/%s@%s' % m[0]
    rec = man['patches'].pop(k); rec['purl'] = k + '?vcs_url=x'; man['patches'][rec['purl']] = rec
    json.dump(man, open(os.path.join(p, '.socket/manifest.json'), 'w'))
@variant
def peer_copy_readonly_file(p, ctx):
    m = pkgs(p); d1 = peer_dir(p, m[0]); stage(p, m); os.chmod(os.path.join(d1, 'index.js'), 0o444)
@variant
def all_three_have_peers(p, ctx):
    m = pkgs(p)
    for mod in m: peer_dir(p, mod, 1); peer_dir(p, mod, 2)
    stage(p, m)
VARIANTS = V
